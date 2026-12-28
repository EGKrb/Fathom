> 🇬🇧 [English version](building.md) · [← README](../../README.fr.md) · [Documentation](../../README.fr.md#documentation)

# Compiler soi-même

Prérequis : Windows 10/11, **Visual Studio 2022** (charge de travail C++), **CMake** ≥ 3.15, **Ninja**, **git**, Python 3 (pour les tests).

```bat
git clone --recursive https://github.com/EGKrb/Fathom
cd Fathom

:: 64 bits, dans un terminal « x64 Native Tools » (ou après vcvars64.bat)
cmake -B build64 -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_UNITY_BUILD=ON -DCMAKE_UNITY_BUILD_BATCH_SIZE=6
cmake --build build64

:: 32 bits, dans un terminal « x86 Native Tools » (ou après vcvars32.bat)
cmake -B build32 -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_UNITY_BUILD=ON -DCMAKE_UNITY_BUILD_BATCH_SIZE=6
cmake --build build32
```

Les exécutables sont produits dans `bin\x64` et `bin\x32` (Qt et les dépendances sont copiés automatiquement).

```bat
:: Plugins pybridge et ExtraCmds (même terminal que l'architecture voulue ; build-x32 en 32 bits) ;
:: le plugin Triton : powershell -File triton\build.ps1 -Sdk <dossier pluginsdk> (les deux architectures)
:: le plugin Decompiler : powershell -File decompiler\build.ps1 -Sdk <dossier pluginsdk>
:: NoVmp et vtildump (64 et 32 bits) : powershell -File novmp\build.ps1
:: vmpeel (le sous-module) : powershell -File vmpeel\build.ps1 -Target all -RemillDeps <remill-deps>, puis
::   py -m venv vmpeel\.venv && vmpeel\.venv\Scripts\python -m pip install -r vmpeel\requirements.txt
:: DiE-Helper (le sous-module, avec ses propres sous-modules ; Qt 6.8 pour MSVC 2022 x64 dans C:\Qt) : die-helper\build_helper_win64.cmd
::   (cmake -DDIE_BUILD_TRANSLATIONS=OFF sans les outils linguist de Qt), sortie die-helper\release\die_win64_qt6
:: Sextant (le sous-module) : son build portable, sextant-<version>-portable.zip de sa release, extrait dans
::   sextant\dist\pyinstaller (ou construit là par son build.ps1 puis packaging\make_setup.ps1)
:: remill (le sous-module ; LLVM 17 et ses dépendances d'abord : des heures) : powershell -File remill\build.ps1
:: rev.ng pour Windows (le sous-module ; MSYS2 ; LLVM 16 d'abord : des heures) : powershell -File revng\build.ps1
cd pybridge
cmake -B build-x64 -G Ninja -DCMAKE_BUILD_TYPE=Release -DX64DBG_SDK=<dossier pluginsdk>
cmake --build build-x64
cd ..\extracmds
cmake -B build-x64 -G Ninja -DCMAKE_BUILD_TYPE=Release -DX64DBG_SDK=<dossier pluginsdk> -DCMAKE_PREFIX_PATH=%CD%\..\build64\_deps\qt5-src
cmake --build build-x64
```

Par défaut, les plugins utilisent le `pluginsdk` d'un x64dbg installé avec winget ; sinon, indiquez celui d'une release (`-DX64DBG_SDK=...\pluginsdk`). Pour ExtraCmds, `-DCMAKE_PREFIX_PATH=<dépôt>\build64\_deps\qt5-src` (le Qt 5.12.12 d'x64dbg, présent après le build 64 bits) compile aussi `ExtraCmdsGui.dll`, ses onglets **HvKdFusion** et **Time Travel**, que le plugin ne charge que sous l'interface graphique (ExtraCmds.dp64 ne lie pas Qt, pour que `headless.exe` le charge) ; sans lui, ou en 32 bits, ExtraCmds se compile en lignes de commande seules.

```powershell
# Visualiseur de dumps (terminal « x64 Native Tools », après la compilation 64 bits dont il réutilise Qt)
.\tools\build-minidump-viewer.ps1                    # produit build-cross-x64\minidump.exe, à copier dans bin\x64
```

```powershell
.\plugins\install-plugins.ps1                       # plugins tiers dans bin\x32 et bin\x64
py src\tests\run.py --arch x64                       # suite de tests (dont trace_export)
python hvkdfusion\tests\test_servers.py              # tests protocolaires wineye MCP/DAP/gdb
.\tools\make-release.ps1 -Version 1.16.0              # archives de release dans dist\ (stage aussi release\)
py tools\smoke-test.py --release release\release     # smoke test de la release : chaque famille de commandes, x64 et x32
.\tools\build-installer.ps1 -Version 1.16.0           # dist\Fathom_1.16.0_setup.exe (nécessite NSIS)
```

**Builds à distribuer.** Les compilateurs et éditeurs de liens enregistrent les chemins du build (`__FILE__`, le
chemin du PDB dans chaque exécutable, le dossier de travail et les chemins des objets dans les PDB, les fichiers
temporaires de l'éditeur de liens) : un build fait sous `C:\Users\<vous>` vous nomme dans ses exécutables et ses
symboles. Les releases de Fathom sont compilées depuis un lecteur substitué (`subst L: %USERPROFILE%`), avec des
chemins qui ne nomment personne : arbres de build configurés depuis `L:\Fathom` (`cmake -S L:\Fathom -B
L:\Fathom\build64`), `ninja` lancé dedans (pas `cmake --build`, qui résout le lecteur substitué vers son vrai chemin),
`TEMP` / `TMP` sous `L:`, et les PDB supprimés d'abord (une édition de liens incrémentale garde les anciens
enregistrements). NoVmp se compile par `L:\Fathom\novmp\build.ps1`, remill par `L:\Fathom\remill\build.ps1 -Deps
L:\remill-deps`, rev.ng par `revng\build.ps1 -PrefixMap C:/Users/<vous>=C:/build` depuis son vrai chemin (MSYS2 résout les lecteurs substitués :
ses compilateurs réécrivent donc le préfixe).

## Mettre à jour depuis x64dbg officiel

```bat
git remote add upstream https://github.com/x64dbg/x64dbg
git fetch upstream
git merge upstream/development
git submodule update --init --recursive
```

## Organisation du dépôt

Fichiers propres à Fathom (le reste est identique à x64dbg) :

```
src/dbg/TraceExport.cpp, .h          commande TraceExport
src/dbg/ftt/ftt.h                    format .ftt (time travel) : écriture et lecture
extracmds/src/ttmodel.*, ttpanel.*   navigation Time Travel, commandes tt.* et onglet
src/dbg/commands/cmd-tracing.cpp     déclaration de la commande
src/tests/trace_export/              test automatique
docs/commands/tracing/TraceExport.md documentation de la commande
pybridge/
  src/                               plugin (serveur, API)
  python/x64dbg_bridge.py            client Python
  examples/                          exemples Python
  headless/                          lanceur et modèles headless
extracmds/src/extracmds.cpp          plugin ExtraCmds (.init, .save, scylla_hide.*, hvkd*, wineye)
extracmds/src/hvkdpanel.h, .cpp      onglet GUI HvKdFusion (Qt, 64 bits)
extracmds/src/emucmds.cpp            commandes emu.* (émulateur)
extracmds/tests/                     tests de Time Travel et de l'émulateur (headless)
triton/                              plugin Triton (sym.*, taint.* : exécution symbolique, teinte)
  src/                               commandes, session sur le débogué ou une trace .ftt
  third_party/Triton/                Triton (Apache-2.0), intégré sans modification (FATHOM.md)
  build.ps1, tests/                  compilation (Z3, Capstone épinglés), test headless
decompiler/                          plugin Decompiler (decompile : le décompilateur de Ghidra sur le débogué)
  third_party/ghidra/                décompilateur, zlib et spécifications sleigh x86 de Ghidra (Apache-2.0, FATHOM.md)
novmp/                               NoVmp + VTIL (dévirtualisation de VMProtect, x64 et x86), vtildump, build.ps1
vmpeel/                              vmpeel (sous-module, github.com/EGKrb/vmpeel) : dévirtualisation de VMProtect, peel
sextant/                             Sextant (sous-module, github.com/EGKrb/sextant) : désassembleur, décompilateur, signatures
die-helper/                          DiE-Helper (sous-module, github.com/Zeyfrost/DiE-Helper) : Detect It Easy + analyse de packing
remill/                              remill (sous-module, github.com/EGKrb/fathom-remill) : compilé pour Windows, build.ps1, dist\ (remill-lift)
binja/                               plugin Binary Ninja (fathom_binja) et son test
revng/                               rev.ng (sous-module, github.com/EGKrb/fathom-revng) : porté sous Windows, third_party/revng (modifié), patches/ (QEMU), build.ps1, dist\
analysis/                            scripts angr / miasm des commandes angr.* et miasm.*, miasm (GPL-2.0+)
extracmds/src/toolcmds.cpp           commandes novmp, vmpeel.*, remill.lift, revng.decompile, sextant.*, die.*, binja, angr.*, miasm.*, analysis.setup
emulator/                            émulateur (dumpulator, Python)
  fathom_emu.py                      ligne de commande des commandes emu.*, écriture des traces x64dbg
  dumpulator/, minidump/             dumpulator (BSL-1.0) et son lecteur de minidumps (MIT), modifications dans README.md
  tests/test_avx.py                  émulation AVX/AVX2 vérifiée contre le processeur
hvkdfusion/                          HvKdFusion (débogage noyau / forensics mémoire Hyper-V, Python)
  hvkdfusion.py, wineye.py, hvkd.ps1 CLI, REPL façon WinDbg, lanceur avec élévation
  plugin_build/                      en-têtes hvlib + hvlib.lib de LiveCloudKd (compilation du plugin hvmm)
  LICENSE                            licence de HvKdFusion et composants tiers
plugins/
  install-plugins.ps1                installeur des plugins tiers
  THIRD-PARTY.md                     versions, licences, empreintes
tools/
  make-release.ps1                   construction des archives de release
  build-installer.ps1                construction de l'installateur NSIS (dist\Fathom_<v>_setup.exe)
  fathom-installer.nsi               script d'installation NSIS
  build-minidump-viewer.ps1          compilation du visualiseur de dumps (src/cross/minidump)
  LISEZMOI.md                        démarrage rapide inclus dans l'archive
  smoke-test.py                      test de fumée d'une release (headless.exe, chaque plugin et outil)
  upstream-drift.sh                  contrôle hebdomadaire de l'écart avec x64dbg en amont (CI)
  LGPL-3.0.txt                       licence de Qt, livrée avec DiE-Helper
NOTICE, PLUGIN-EXCEPTION.md, CHANGELOG.md   fichiers du projet / juridiques
docs/fathom/                         documentation de Fathom (anglais .md, français .fr.md)
README.x64dbg.md                     README officiel d'x64dbg
README.md, README.fr.md              page d'accueil (anglais, français)
```
