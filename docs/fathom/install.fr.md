> 🇬🇧 [English version](install.md) · [← README](../../README.fr.md) · [Documentation](../../README.fr.md#documentation)

# Installation

Depuis la [page des releases](https://github.com/EGKrb/Fathom/releases/latest), au choix :

- **Installateur** — lancez `Fathom_<version>_setup.exe`. Il installe **par utilisateur, sans admin** dans `%LOCALAPPDATA%\Programs\Fathom` — un dossier inscriptible, ce qui compte car Fathom (x64dbg) garde sa configuration (`x64dbg.ini`) et ses bases (`db\`) à côté des exécutables. Il ajoute des raccourcis (menu Démarrer + bureau) et un désinstalleur dans Ajout/Suppression de programmes.
- **Portable** — téléchargez `Fathom_<version>.zip` et extrayez-le dans un dossier **où vous avez le droit d'écrire** (ex. `C:\Outils\Fathom`, **pas** `C:\Program Files`), pour la même raison.

Puis lancez **Fathom** (le raccourci, ou `Fathom.exe` — le lanceur choisit l'architecture), ou directement `x64\x64dbg.exe` / `x32\x32dbg.exe` pour une cible 64 ou 32 bits.

Facultatif : installez OllyDumpEx (non redistribuable, voir [Plugins inclus](plugins.fr.md)) :
   ```powershell
   cd release
   powershell -ExecutionPolicy Bypass -File .\install-plugins.ps1 -Plugins OllyDumpEx
   ```

Contenu de l'archive :

```
release\
  Fathom.exe                 lanceur
  x64\  x32\                 débogueur 64 / 32 bits, headless.exe, plugins\ (Triton.dp64 avec libz3.dll...)
  x64\minidump.exe           visualiseur de dumps mémoire (.dmp)
  translations\              interface traduite (dont le français : Options > Langue)
  themes\                    thème sombre
  pybridge\                  client Python, exemples, modèles headless
  emulator\                  émulateur des commandes emu.* (dumpulator, Python)
  novmp\                     NoVmp.exe / NoVmp32.exe et vtildump (commande novmp : dévirtualisation de VMProtect, x64 / x86)
  vmpeel\                    vmpeel (commandes vmpeel.* : dévirtualisation de VMProtect 3.0 – 3.11, peel)
  remill\                    remill-lift-17.exe et ses sémantiques (commande remill.lift : IR LLVM)
  binja\                     fathom_binja, le plugin Binary Ninja (synchronisation avec Fathom)
  revng\                     rev.ng pour Windows (commande revng.decompile), dans son archive : Fathom_<version>_revng.zip
  sextant\                   Sextant, portable (commandes sextant.*), dans son archive : Fathom_<version>_sextant.zip
  die\                       DiE-Helper (commandes die.* : Detect It Easy, analyse de packing), dans son archive : Fathom_<version>_die.zip
  analysis\                  scripts angr et miasm (commandes angr.*, miasm.*), miasm
  install-plugins.ps1        installe/met à jour ScyllaHide, xAnalyzer, OllyDumpEx
  licenses\                  licences d'x64dbg et des plugins
  LISEZMOI.md                démarrage rapide
pluginsdk\                   en-têtes et bibliothèques pour écrire des plugins
commithash.txt               commit exact de la compilation
```

Un second fichier, `Fathom_<version>_symbols.zip`, contient les symboles de débogage (`.pdb`), utiles seulement pour analyser un plantage d'x64dbg lui-même. `SHA256SUMS.txt` donne les empreintes des deux archives.
