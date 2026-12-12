> 🇬🇧 [English version](pybridge.md) · [← README](../../README.fr.md) · [Documentation](../../README.fr.md#documentation)

# pybridge : piloter x64dbg depuis Python

```
 script Python                         x64dbg / headless.exe
 x64dbg_bridge.py   ── TCP 127.0.0.1:27041 ──►  plugin pybridge.dp64
 (bibliothèque          une requête JSON          (thread serveur)
  standard seule)       par ligne                      │
                    ◄── une réponse JSON ──    API x64dbg : commandes,
                                               expressions, mémoire...
```

Le plugin ouvre un serveur **uniquement sur l'interface locale** (127.0.0.1) et traduit chaque requête en appel à l'API d'x64dbg. Le client Python n'a **aucune dépendance**.

## Démarrage

- `Debugger.launch(dossier_x64dbg)` démarre `headless.exe` (ou `x64dbg.exe` avec `gui=True`) avec la variable `X64DBG_PYBRIDGE_PORT`, ce qui démarre automatiquement le serveur, puis s'y connecte. À la fin du bloc `with`, le débogage est arrêté et `headless.exe` fermé.
- Dans un x64dbg déjà ouvert : commande `pybridge.start` (port décimal facultatif, 27041 par défaut), puis `Debugger()` en Python. Aussi : `pybridge.stop`, `pybridge.status`.

```python
import sys
sys.path.insert(0, r"C:\Outils\x64dbg\release\pybridge\python")
from x64dbg_bridge import Debugger

with Debugger.launch(r"C:\Outils\x64dbg\release") as dbg:
    dbg.init(r"C:\Windows\System32\whoami.exe")           # démarre et attend la 1re pause

    # Breakpoint qui journalise sans s'arrêter
    dbg.set_breakpoint("kernelbase.CreateFileW", break_=False,
                       log="CreateFileW({utf16@arg.get(0)})")

    # Breakpoint qui s'arrête
    dbg.set_breakpoint("kernelbase.LoadLibraryExW")
    if dbg.run(wait=True, timeout=10):
        print("DLL :", dbg.read_string(dbg.eval("arg.get(0)"), wide=True))
        print(dbg.regs())
        for ins in dbg.disasm("cip", 5):
            print(hex(ins["address"]), ins["text"])
```

## API Python

| Catégorie | Méthode | Description |
|---|---|---|
| Session | `Debugger.launch(dir, arch="x64", gui=False, port, log_file)` | démarre x64dbg et se connecte |
| | `init(path, arguments, cwd)` / `attach(pid)` | lance / s'attache, attend la première pause |
| | `stop()`, `close()` | arrête le débogage / ferme la session |
| Exécution | `run(wait=False, timeout=10, pass_exceptions=False)` | reprend ; avec `wait=True`, renvoie `True` si le programme s'est de nouveau arrêté |
| | `pause()`, `step_into()`, `step_over()`, `step_out()` | renvoient `True` une fois en pause |
| | `wait(timeout)`, `state()` | attente de pause ; état `{debugging, running, cip}` |
| Registres | `regs()`, `reg(nom)`, `set_reg(nom, valeur)` | registres généraux, IP, drapeaux |
| Mémoire | `read(adr, taille)`, `write(adr, octets)`, `read_ptr(adr)`, `read_string(adr, wide)`, `is_valid(adr)` | lecture/écriture (jusqu'à 64 Mo par appel) |
| | `disasm(adr, n)` | `n` instructions : adresse, taille, texte, octets |
| Breakpoints | `set_breakpoint(adr, condition, log, command, break_, singleshot)` | logiciel, avec condition, texte de log et commande automatiques |
| | `set_hardware_breakpoint(adr, kind="x"/"w"/"r", size)`, `delete_breakpoint(adr)` | matériel ; suppression (tous si `adr` absent) |
| Traces | `trace(fichier, condition, max_steps, step_over)` | trace (et enregistre) jusqu'à la condition |
| | `export_trace(trace, sortie, fmt, slide)` | `TraceExport` (`fmt` : `json`, `csv`, `tenet`, `frinet`, `ftt`) ; renvoie le nombre d'instructions |
| Émulation | `emulate_call(adr, *args, trace=False)` | `emu.call` : la fonction appelée dans l'émulateur ; renvoie sa valeur de retour (`args` : entiers, expressions, `"str:..."`, `"wstr:..."`, `"buf:N"`, `"bytes:HEX"`) |
| | `emulate_run(fin=0, nombre=0, trace=False)` | `emu.run` : le thread courant poursuivi dans l'émulateur ; renvoie l'adresse d'arrêt |
| | `minidump(chemin)`, `emulator(dump=None, **options)` | sauvegarde le débogué dans un minidump ; `emulator()` en renvoie un `dumpulator.Dumpulator` dans le processus du client |
| Commandes | `cmd("texte")`, `command(nom, *args)`, `eval(expr)`, `result` | toute commande x64dbg ; `command()` échappe les arguments texte |

Les adresses et valeurs acceptent un **entier** ou une **expression x64dbg** (chaîne) ; les résultats sont des entiers Python. Les erreurs (mémoire illisible, expression invalide, commande refusée) lèvent `BridgeError` avec le message d'x64dbg.

## Exemples fournis ([`pybridge/examples/`](../../pybridge/examples))

| Script | Ce qu'il fait |
|---|---|
| `api_monitor.py cible.exe` | journalise les appels à CreateFileW, CreateProcessW, LoadLibraryExW, VirtualAlloc, VirtualProtect, WriteProcessMemory... avec leurs arguments, sans arrêter le programme |
| `trace_to_json.py cible.exe --steps 20000 --out dossier` | trace depuis le point d'entrée, exporte en JSON/CSV, affiche les instructions les plus exécutées et le nombre d'écritures mémoire |
| `dump_memory.py --target cible.exe --addr "mod.base(cible.exe)" --size "mod.size(cible.exe)" --out m.bin` | sauvegarde une zone mémoire (ou `--pid` pour un processus existant, `--at` pour attendre une adresse) |
| `step_log.py cible.exe --count 50` | pas à pas en affichant les registres modifiés par chaque instruction |

Les exemples utilisent l'x64dbg indiqué par `--x64dbg` ou la variable d'environnement `X64DBG_DIR`.

## Protocole (pour d'autres langages)

Une requête JSON par ligne, une réponse JSON par ligne :

```
→ {"id": 1, "method": "mem_read", "params": {"addr": "rsp", "size": 16}}
← {"id": 1, "result": "00000000000000009512A857F77F0000"}
→ {"id": 2, "method": "mem_read", "params": {"addr": 0, "size": 4}}
← {"id": 2, "error": "cannot read memory"}
```

Méthodes : `ping`, `cmd`, `eval`, `state`, `wait`, `run`, `pause`, `step_into`, `step_over`, `step_out`, `stop`, `regs`, `reg_get`, `reg_set`, `mem_read`, `mem_write`, `mem_valid`, `disasm` (paramètres dans [`pybridge/src/api.cpp`](../../pybridge/src/api.cpp)).

## Sécurité et limites

- **Tout programme local qui se connecte au port contrôle le débogueur** (lecture/écriture de la mémoire du processus débogué, exécution de commandes). Le serveur n'écoute que sur 127.0.0.1 et ne démarre que sur demande ; ne le laissez pas actif inutilement.
- Un seul client à la fois ; les requêtes sont traitées dans l'ordre.
- `run()` ne bloque pas par défaut : utilisez `wait=True` ou `wait()` avec un délai, puis `pause()` si besoin.
