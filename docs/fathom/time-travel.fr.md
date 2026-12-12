> 🇬🇧 [English version](time-travel.md) · [← README](../../README.fr.md) · [Documentation](../../README.fr.md#documentation)

# Time Travel : explorer une trace à reculons

Une trace convertie au format **`.ftt`** (Fathom Time Travel, [`docs/developers/ftt.md`](../../docs/developers/ftt.md)) s'explore en arrière comme en avant **sans quitter le débogueur**, comme une session de débogage « time travel » :

```
StartTraceRecording "C:\traces\cible.trace64"
TraceIntoConditional 0, .100000
StopTraceRecording
TraceExport "C:\traces\cible.trace64", "C:\traces\cible.ftt", ftt, regs=all
tt.open "C:\traces\cible.ftt"          // ou l'ouvrir depuis l'onglet Time Travel
```

Ce que le format enregistre :

- **une chronologie par thread**, synchronisées par un numéro de séquence global : l'état de chaque thread est connu à tout instant, et l'on peut sauter d'un thread à l'autre à un instant T ;
- des **marqueurs de changement de contexte** explicites (horodatés quand l'enregistreur les a écrits) ;
- des **deltas stricts** : une image complète des registres par bloc, puis seulement les registres modifiés, et seulement le contenu mémoire pas encore connu ;
- des **instantanés mémoire** à intervalles réguliers (`snapshot=`) : la mémoire à n'importe quel instant se reconstruit depuis le dernier instantané plus un rejeu borné ;
- des **blocs compressés LZ4 et un index** en fin de fichier, pour accéder directement à n'importe quelle instruction ;
- les **registres au niveau de détail choisi** (`regs=gpr`, `fpu`, `sse`, `avx`, `all`).

## Onglet Time Travel (GUI)

Le plugin ExtraCmds 64 bits ajoute un onglet **Time Travel** (dans `ExtraCmdsGui.dll`, à côté de lui, compilée avec Qt) :

- **Ouvrir une trace…** : un `.ftt`, ou une `.trace64` / `.trace32` enregistrée par x64dbg (convertie à la volée avec tous les registres) ;
- **chronologies par thread** : une piste par thread, la ligne rouge est la position ; un clic sur une piste montre **ce thread à cet instant** ;
- navigation : début / fin, instruction précédente / suivante **de tous les threads** (◀◀ ▶▶) ou **du thread affiché** (◀ ▶), aller à l'instruction n ;
- les **instructions autour de la position** (changements de contexte surlignés, au besoin le thread affiché seul), double-clic pour s'y rendre ;
- les **registres** du thread affiché, en rouge ceux modifiés par son instruction précédente, généraux / x87 / SSE / tous ;
- la **mémoire à cet instant** (adresse ou registre, `csp` par défaut) : `??` inconnu, minuscules = valeur lue plus tard (déduite) ;
- **exécution précédente / suivante** d'une adresse, **écriture précédente / suivante** à une adresse (« qui a écrit ça ? ») ;
- **Afficher dans le CPU** quand le processus débogué est celui de la trace.

Rien ne touche au processus débogué : l'onglet ne fait que lire la trace.

## Commandes

La même navigation dans les scripts et `headless.exe` (ExtraCmds, x64 et x32 : le plugin lui-même n'utilise pas Qt) ; l'onglet suit les commandes. `$result` reçoit la position (ou la valeur lue).

| Commande | Effet |
|---|---|
| `tt.open fichier` / `tt.close` / `tt.info` | ouvre un `.ftt` (ou convertit une `.trace64`), le ferme, résumé, threads et ordre des threads |
| `tt.seek n` | aller à l'instruction n (numéro de séquence global) |
| `tt.next [n]` / `tt.prev [n]` | n instructions en avant / en arrière, tous threads |
| `tt.tnext [n]` / `tt.tprev [n]` | n instructions en avant / en arrière dans le thread affiché |
| `tt.thread tid` | voir un autre thread au même instant |
| `tt.regs [all]` | registres du thread affiché (`*` = modifié) ; `$result` = pointeur d'instruction |
| `tt.mem adresse[, taille]` | mémoire à cet instant ; `$result` = première valeur de la taille d'un pointeur |
| `tt.find adresse` / `tt.findback adresse` | exécution suivante / précédente d'une adresse |
| `tt.write adresse[, taille]` / `tt.writenext ...` | écriture précédente / suivante en mémoire |
| `tt.show` | afficher l'onglet Time Travel au premier plan |

## Enregistrement

Les traces viennent de l'enregistreur de x64dbg (pas-à-pas, `StartTraceRecording`) : le débogueur arrête le programme à chaque instruction. Il est environ **2,5 fois plus rapide que dans Fathom 1.2.0** (environ 11 800 instructions enregistrées par seconde au lieu de 4 700 avec `TraceIntoConditional` sur la machine de référence ; 19 000 au lieu de 8 900 sans enregistrement). Pendant le traitement d'un événement de débogage, tous les threads du programme sont gelés : TitanEngine lit désormais le contexte d'un thread une fois par événement au lieu d'une fois par registre, réutilise les handles de threads qu'il possède et ne suspend plus des threads déjà gelés, et l'enregistreur écrit ses blocs par paquets au lieu d'une écriture par instruction. `Engine` / `ContextCache` à 0 rétablit l'ancien comportement. Cela reste du pas-à-pas : adapté aux fonctions, fragments de code et challenges plutôt qu'à des programmes entiers.

Deux options gardent le pas-à-pas sur le code étudié :

- **`TraceSetSkip system`** (ou `TraceSetSkip only, monmodule.dll`) exécute à pleine vitesse les appels vers les modules non suivis : l'appel est franchi en step over et enregistré comme une seule instruction, marquée dans la trace et dans l'export JSON (`skip`). Sur une boucle qui appelle `wsprintfA`, `lstrlenA` et `GetTickCount64`, puis `qsort`, l'enregistrement de la fonction passe de 255 571 à 69 711 instructions et de 20,3 s à 5,5 s ; il reste le code du programme lui-même. Le code d'un appel sauté n'est pas enregistré, ni les rappels qu'il fait vers le code suivi.
- Pendant l'enregistrement, les registres (AVX compris) sont lus en un seul appel système par instruction : environ 12 % plus rapide.

Par défaut (`TraceSetThreads current`), l'enregistreur fait avancer un thread pendant que les autres s'exécutent librement : l'ordre des instructions de plusieurs threads dans la trace est l'ordre observé par le débogueur. Pour savoir quand il est exact, l'enregistreur échantillonne tous les threads (temps CPU et registres en mode utilisateur) au début et à la fin de l'enregistrement, à chaque changement de contexte et toutes les 4096 instructions. Un intervalle pendant lequel aucun autre thread n'a exécuté de code a un ordre **exact** ; sinon l'ordre est **approximatif** et les threads qui ont tourné hors de la trace sont listés avec leurs cycles CPU : `tt.info`, infobulles des changements de contexte dans l'onglet Time Travel, membre `cpu` de l'export JSON, `$result1` / `$result2` de `TraceExport`. Les threads qui se sont seulement réveillés dans le noyau (les suspensions du débogueur réveillent les threads en attente) ne le rendent pas approximatif.

**`TraceSetThreads all`** fait avancer pas à pas tous les threads, y compris ceux créés pendant la trace : chaque instruction de chaque thread est enregistrée, dans l'ordre des événements de débogage, et écrite une fois exécutée (sa mémoire est lue après elle, quoi qu'aient fait les autres threads entre-temps). Sur un programme dont quatre workers incrémentent un compteur partagé par une instruction atomique, entre une section critique et une boucle d'attente active, les 800 incréments sont tous enregistrés et se suivent dans l'ordre global (0 → 1 → … → 800) en 64 bits ; en 32 bits (WoW64), 792 à 800 selon les exécutions, quelques appels d'un thread échappant à la trace. Les threads s'exécutent toujours en parallèle : deux threads qui exécutent une instruction au même moment sur deux processeurs ne sont ordonnés que par leurs événements de débogage, et la valeur lue après la première peut déjà contenir l'écriture de la seconde (environ un quart des incréments quand trois workers ne font rien d'autre, test `trace_all_threads`). Un thread qui perd son drapeau TF sans le signaler (`NtContinue` au démarrage d'un thread ou après une exception) est réarmé en quelques événements. `tid()` dans la condition d'arrêt permet de s'arrêter sur un thread. L'instrumentation binaire dynamique et Intel PT ne sont pas utilisés : Intel PT exige un processeur Intel et un pilote noyau.
