> 🇬🇧 [English version](commands.md) · [← README](../../README.fr.md) · [Documentation](../../README.fr.md#documentation)

# Commandes ajoutées et dumps mémoire

Le plugin **ExtraCmds** ([`extracmds/`](../../extracmds/src/extracmds.cpp)) ajoute ces commandes, utilisables dans la barre de commande, les scripts, `headless.exe` et pybridge :

| Commande | Effet |
|---|---|
| `.init fichier.exe[, arguments[, dossier]]` | lance et débogue le programme (identique à `init`) |
| `.init fichier.dmp` | ouvre le dump dans le **visualiseur de dumps** (voir ci-dessous) ; un crash dump **noyau** (`MEMORY.DMP`) ou une image `.raw`/`.mem`/`.vmem` s'ouvre dans **wineye** ([HvKdFusion](hvkdfusion.fr.md)) |
| `.save` | sauvegarde la base de données du programme (commentaires, labels, breakpoints) — comme `dbsave` |
| `.save fichier.dmp` | écrit un minidump complet du processus — comme `minidump` |
| `.save fichier.dd64` | sauvegarde la base de données dans ce fichier — comme `dbsave fichier` |
| `.save fichier, adresse` | sauvegarde la zone mémoire qui contient l'adresse (`mem.base` / `mem.size`) |
| `.save fichier, adresse, taille` | sauvegarde une plage mémoire — comme `savedata` (taille en hexadécimal : `100` = 256 octets, `.256` en décimal) |
| `scylla_hide.status` | affiche si ScyllaHide est actif, son profil et les profils disponibles |
| `scylla_hide.enable [profil]` | active ScyllaHide : profil donné (nom exact ou début du nom, ex. `vmprotect`, `basic`), sinon le dernier profil actif, sinon « Basic » |
| `scylla_hide.disable` | désactive ScyllaHide (profil « Disabled ») |
| `hvkd [action [options]]`, `hvkd.log`, `hvkd.check`, `wineye` | HvKdFusion, voir [plus bas](hvkdfusion.fr.md) |

```
scylla_hide.enable basic
.init "C:\cible.exe"
.save "C:\out\cible.dmp"
.save "C:\out\pile.bin", rsp
.init "C:\out\cible.dmp"
```

Fonctionnement :

- **ScyllaHide** ne lit sa configuration qu'au chargement. `scylla_hide.enable/disable` modifie `plugins\scylla_hide.ini` (`CurrentProfile`) puis recharge le plugin (`plugunload` + `plugload`) : le profil s'applique immédiatement, sans redémarrer x64dbg. Les protections sont injectées **au démarrage ou à l'attachement** du programme : si un programme est déjà en cours de débogage, relancez-le pour qu'il prenne le nouveau profil.
- **Un dump n'est pas un processus** : x64dbg débogue des programmes en cours d'exécution et ne peut pas « charger » un `.dmp` (pas d'exécution, de pas à pas ni de breakpoints sur un dump). `.init fichier.dmp` ouvre donc le **visualiseur de dumps** `x64\minidump.exe`, issu du code officiel d'x64dbg (`src/cross/minidump`) : carte mémoire, désassemblage, vue hexadécimale, threads et registres. Il lit les dumps de processus 32 et 64 bits et peut aussi être lancé seul (`minidump.exe fichier.dmp`). Pour analyser un dump avec des commandes et des scripts, utilisez WinDbg (`cdb -z fichier.dmp`).
