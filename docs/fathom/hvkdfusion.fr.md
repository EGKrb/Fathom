> 🇬🇧 [English version](hvkdfusion.md) · [← README](../../README.fr.md) · [Documentation](../../README.fr.md#documentation)

# HvKdFusion : débogage noyau et forensics mémoire Hyper-V

x64dbg s'arrête au mode utilisateur. **HvKdFusion** ([`hvkdfusion/`](../../hvkdfusion/README.md), fusionné depuis [EGKrb/HvKdFusion](https://github.com/EGKrb/HvKdFusion)) couvre le noyau et la mémoire entière d'une machine — une **VM Hyper-V live** ou une **image mémoire** — en reliant LiveCloudKd (`hvlib.dll`/`hvmm.sys`, mémoire des invités Hyper-V), WinDbg/kd, MemProcFS + LeechCore (+ Dokany pour monter la mémoire en lecteur) et ntoseye, sous une seule CLI Python. Il apporte **wineye**, un REPL natif façon WinDbg (`ps`, `lm`, `!process`, `x nt!...`, `db/dq`, `dt`, `!vad`, `!handle`, `s`) sur `vmm.dll`, sans WSL ni Dokany, avec gel/reprise/registres sur une VM live.

| Commande (ExtraCmds) | Effet |
|---|---|
| `hvkd` | menu interactif dans une console : choix de la VM puis déboguer (WinDbg/kd/EXDI), dump, lire, écrire, reprendre, ntoseye, monter |
| `hvkd action [options]` | n'importe quelle action HvKdFusion dans une console, ex. `hvkd dump --vm 0 --out C:\dumps\vm0.raw`, `hvkd debug --vm 0 --engine windbg` |
| `hvkd.log action [options]` | idem, sans fenêtre, sortie dans le journal d'x64dbg : `hvkd.log list`, `hvkd.log read --vm 0 --addr 0x1000 --size 0x100` |
| `hvkd.check [--deep]` | tableau de préparation de chaque composant, dans le journal |
| `wineye fichier` / `wineye --live --vm 0` | wineye sur un dump noyau / une image brute, ou sur une VM live |

```
hvkd.check
hvkd dump --vm 0 --type linear --out C:\dumps\vm0.raw
.init C:\dumps\vm0.raw
wineye --live --vm 0
```

Les opérations mémoire sur une VM exigent les droits administrateur : `hvkd` demande l'élévation (UAC) quand il le faut. Les composants tiers ne sont **pas inclus** (licences, pilotes noyau) : installez-les ou compilez-les, puis lancez une fois `python hvkdfusion.py setup` — voir [hvkdfusion/README.md](../../hvkdfusion/README.md) (en anglais). Nécessite Python 3.11+ sur le `PATH`.

## Onglet HvKdFusion (GUI)

Quand les onglets d'ExtraCmds sont compilés (`ExtraCmdsGui.dll`, avec Qt : par défaut pour le plugin 64 bits, voir [Compilation](building.fr.md)), il ajoute un onglet dockable **HvKdFusion** (menu Affichage / barre d'onglets), sans rien à taper :

- un **sélecteur de VM** + **Rafraîchir**, et **Ouvrir un dump…** pour cibler un crash dump / une image brute plutôt qu'une VM live ;
- un **panneau d'état** des composants (pastilles vert/orange/rouge, le tableau `check`) avec les fonctionnalités disponibles et un bouton **Setup** ;
- un **tableau de processus** triable (`ps`) ; sélectionner un processus remplit les onglets **Modules / VAD / Handles** (`lm` / `!vad` / `!handle`) ;
- des boutons **Dump / Debug / Monter** qui agissent sur la VM sélectionnée (élévation demandée au besoin).

L'onglet pilote les mêmes outils Python via leur sortie JSON et ne bloque jamais x64dbg (tous les appels sont asynchrones). 64 bits uniquement ; sans `ExtraCmdsGui.dll`, et dans `headless.exe`, les commandes restent.
