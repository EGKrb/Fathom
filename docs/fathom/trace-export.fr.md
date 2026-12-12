> 🇬🇧 [English version](trace-export.md) · [← README](../../README.fr.md) · [Documentation](../../README.fr.md#documentation)

# TraceExport : exporter les traces

```
TraceExport fichier_trace, fichier_sortie[, format[, slide]][, regs=...][, thread=...][, snapshot=...]
```

| Argument | Description |
|---|---|
| `fichier_trace` | trace à lire : `.trace64` avec x64dbg, `.trace32` avec x32dbg, ou un `.ftt` |
| `fichier_sortie` | fichier créé (écrasé s'il existe) |
| `format` | `json`, `csv`, `tenet`, `frinet` ou `ftt`. Sans ce 3e argument : `csv` si le nom se termine par `.csv`, `frinet` s'il se termine par `.tenet`, `ftt` s'il se termine par `.ftt`, sinon `json` |
| `slide` | `frinet` uniquement, facultatif : décalage ASLR (base du module tracé à l'exécution, par ex. `mod.main()`). Par défaut : base du module débogué si la trace lui appartient, sinon aucun |
| `regs=` | registres écrits par `json`, `csv` et `ftt` (niveau de détail) : `gpr` (défaut), `fpu` (x87), `sse` (xmm, mxcsr), `avx` (+ moitiés hautes des ymm), `all`, ou `fpu+sse`… |
| `thread=` | n'exporter que la chronologie de ce thread (par ex. `thread=tid()`) |
| `snapshot=` | `ftt` : instructions entre deux instantanés mémoire (`.65536` par défaut) |

Après la commande, **`$result`** contient le nombre d'instructions exportées. La commande **n'a pas besoin d'un processus en cours de débogage** : elle fonctionne aussi pour convertir des traces anciennes, et dans `headless.exe`.

## Format JSON

```json
{
"version": 1,
"arch": "x64",
"path": "C:\\cible.exe",
"hash": "0x5DD5453A5460CC36",
"instructions": [
{"index": 1, "thread": 21712, "address": "0x7FF757A81290", "module": "cible.exe", "bytes": "E8 4B 02 00 00",
 "disasm": "call 0x00007FF757A814E0",
 "regs": {"rax": "0x7FF757A8128C", "rcx": "0x6254684000", "...": "...", "rip": "0x7FF757A81290", "rflags": "0x202"},
 "mem": [{"address": "0x625451F978", "old": "0x0", "new": "0x7FF757A81295"}]}
]
}
```

| Champ | Contenu |
|---|---|
| `index` | numéro de l'instruction dans la trace (0, 1, 2...) |
| `thread` | identifiant du thread (décimal) |
| `address` | adresse de l'instruction |
| `module` | module contenant l'adresse ; présent seulement si la trace appartient au processus en cours de débogage |
| `bytes`, `disasm` | octets et désassemblage (Zydis) |
| `regs` | registres généraux, pointeur d'instruction et drapeaux **avant** l'exécution de l'instruction (`rax`…`r15`, `rip`, `rflags` en 64 bits ; `eax`…`edi`, `eip`, `eflags` en 32 bits) |
| `mem` | accès mémoire de l'instruction : adresse, valeur avant, valeur après (par blocs de la taille d'un pointeur) |

Les adresses et valeurs sont des **chaînes hexadécimales** : un entier 64 bits ne tient pas dans un nombre JSON standard. En Python : `int(valeur, 16)`. Une instruction est écrite par ligne, ce qui permet aussi `grep` sur le fichier.

## Format CSV

Une ligne par instruction, colonnes `index,thread,address,module,bytes,disasm,<registres>,memory`. La colonne `memory` liste les accès séparés par `;` : `adresse:valeur` si la mémoire n'a pas changé (lecture), `adresse:avant->après` si elle a été modifiée. Le fichier s'ouvre directement dans Excel ou avec `pandas.read_csv`.

## Formats Tenet et Frinet (explorateurs de traces pour IDA Pro)

[Tenet](https://github.com/gaasedelen/tenet) (ret2) et [Frinet](https://github.com/synacktiv/frinet) (Synacktiv) sont des plugins IDA Pro qui permettent de **remonter et avancer dans le temps** d'une trace d'exécution, de poser des points d'arrêt mémoire sur toute la trace et de retrouver l'instruction qui a écrit un registre. Les deux lisent la même trace texte lisible : une ligne par instruction, des entrées `nom=0xvaleur` séparées par des virgules — les registres modifiés depuis la ligne précédente (tous sur la première ligne), le pointeur d'instruction, et les accès mémoire `mr=0xadresse:octets` (lecture / inchangé) ou `mw=0xadresse:octets` (modifié), `octets` étant le contenu après exécution dans l'ordre de la mémoire. Les drapeaux ne sont pas exportés (aucun des deux outils ne les lit).

```
TraceExport C:\traces\cible.trace64, C:\traces\cible.log, tenet
TraceExport C:\traces\cible.trace64, C:\traces\cible.tenet, frinet, mod.main()
```

| | `tenet` | `frinet` |
|---|---|---|
| Une ligne contient | l'état **avant** son instruction, avec la mémoire accédée par la précédente (traceurs de référence de Tenet) | l'instruction, avec les registres **après** son exécution et la mémoire qu'elle a accédée (traceur Frinet) |
| Ordre | registres modifiés, puis `rip`/`eip` en dernier | `rip` d'abord, puis registres modifiés, puis mémoire |
| En-tête | — | `slide=0x…` (décalage ASLR, sert à recaler la trace sur la base IDA) |
| Architectures | x86 et x64 | x64 uniquement (le plugin Frinet ne lit que `rip`/`pc`) |
| Ouverture | IDA : *File > Load file > Tenet trace file* | `frinet index --format tenet cible.tenet cible.db`, puis IDA : *File > Load file > Open Frinet DB* |

```
rax=0x7ff7fa51128c,rcx=0xcee8e5b000,…,r15=0x0,rip=0x7ff7fa51128c          ← tenet
rsp=0xcee90fff18,rip=0x7ff7fa5114e0,mr=0xcee90fff20:0000000000000000,mw=0xcee90fff18:951251faf77f0000

slide=0x7ff7fa510000                                                      ← frinet
rip=0x7ff7fa51128c,rax=0x7ff7fa51128c,…,rsp=0xcee90fff20,…
rip=0x7ff7fa511290,rsp=0xcee90fff18,mr=0xcee90fff20:0000000000000000,mw=0xcee90fff18:951251faf77f0000
```

Limites : x64dbg enregistre chaque accès mémoire comme une valeur de la taille d'un pointeur, un accès peut donc couvrir plus d'octets que l'opérande ; une trace multi-thread est écrite comme une seule chronologie dans les formats texte, sauf si `thread=` en choisit une (le format `.ftt` garde une chronologie par thread) ; en `tenet`, la mémoire de la dernière instruction est perdue (pas de ligne suivante), et en `frinet` les registres après la dernière instruction (ou avant un changement de thread) sont inconnus.

## Fonctionnement interne

[`src/dbg/TraceExport.cpp`](../../src/dbg/TraceExport.cpp) lit le fichier en continu (mémoire constante, quelle que soit la taille de la trace) :

1. vérifie l'en-tête `TRAC` et son JSON (version 1, architecture identique à celle du débogueur), ou ouvre un `.ftt` par son index ;
2. pour chaque bloc d'instruction, applique les registres modifiés à l'état courant (les registres sont encodés par différence), lit les accès mémoire, puis désassemble les octets ;
3. lit les marqueurs de changement de contexte (bloc utilisateur 0x81) et ignore les autres blocs utilisateur (type ≥ 0x80) prévus par le format ;
4. écrit le JSON, le CSV, la trace Tenet, Frinet ou le `.ftt` au fil de l'eau (Tenet/Frinet gardent l'instruction précédente pour placer les accès mémoire et les registres après exécution sur la bonne ligne ; `.ftt` garde un bloc par thread et écrit les instantanés mémoire et l'index).

Sécurités : un fichier de sortie identique au fichier d'entrée est refusé (il serait écrasé) ; une trace **en cours d'enregistrement** peut être exportée, son dernier bloc incomplet est ignoré avec un avertissement ; un fichier corrompu donne un message précis indiquant après combien d'instructions.

Limites : Tenet et Frinet ne reçoivent que les registres généraux (les autres registres passent par `json`, `csv` ou `ftt` avec `regs=`) ; une trace 32 bits doit être exportée avec x32dbg et inversement.

Documentation de la commande : [`docs/commands/tracing/TraceExport.md`](../../docs/commands/tracing/TraceExport.md). Test automatique : [`src/tests/trace_export/`](../../src/tests/trace_export).
