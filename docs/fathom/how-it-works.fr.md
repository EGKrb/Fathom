> 🇬🇧 [English version](how-it-works.md) · [← README](../../README.fr.md) · [Documentation](../../README.fr.md#documentation)

# Comment fonctionne x64dbg

x64dbg est découpé en modules qui communiquent par une couche commune, le *bridge* :

```
 x64dbg.exe / x32dbg.exe        headless.exe
   (interface Qt, x64gui.dll)     (sans interface : console + scripts)
            \                      /
             x64bridge.dll  ── API commune (DbgCmdExec, DbgMemRead, Gui*...)
                    |
              x64dbg.dll  ── le débogueur : commandes, expressions, scripts,
                    |        breakpoints, traces, base de données, plugins
                    |
        TitanEngine / GleeBug ── moteur bas niveau (API de débogage Windows)
                    |
             processus débogué
```

- **Le débogueur (`x64dbg.dll`)** fait tout le travail : il lance ou s'attache au processus, gère les breakpoints (logiciels `INT3`, matériels via les registres de debug, mémoire via les protections de page), évalue les expressions et exécute les commandes.
- **L'interface** et **`headless.exe`** ne sont que des clients du débogueur. `headless.exe` lit les commandes sur son entrée standard, exécute un script avec `-cf`, et écrit le journal sur sa sortie : c'est ce qui permet l'automatisation.
- **Tout est une commande** : chaque action de l'interface correspond à une commande texte (`bp`, `run`, `StepInto`, `savedata`...) utilisable dans la barre de commande, dans un script ou par un plugin.
- **Les expressions** (`rax+8`, `[rsp]`, `kernel32.CreateFileW`, `mod.base(cible.exe)`, `arg.get(0)`) servent partout où une valeur est attendue. **Les nombres y sont en hexadécimal par défaut** ; `.100` signifie 100 en décimal.
- **Les plugins** (`.dp64`/`.dp32` dans `plugins\`) sont chargés par le débogueur, donc aussi dans `headless.exe`. Ils peuvent ajouter des commandes et appeler toute l'API.

## Les traces

Une **trace** enregistre chaque instruction exécutée pendant un pas à pas automatique :

```
StartTraceRecording "C:\traces\cible.trace64"   // ouvre le fichier d'enregistrement
TraceIntoConditional 0, .10000                  // trace jusqu'à ce que la condition soit vraie (0 = jamais), max 10 000 instructions
StopTraceRecording
```

Pour chaque instruction, x64dbg écrit dans le fichier `.trace64` : le thread, les octets de l'instruction, les **registres modifiés** depuis l'instruction précédente (avec un état complet tous les 512 pas) et les **accès mémoire** (adresse, ancienne et nouvelle valeur). Ce format compact (décrit dans [`docs/developers/tracefile.md`](../../docs/developers/tracefile.md)) n'est lisible que par x64dbg : c'est ce que `TraceExport` résout.
