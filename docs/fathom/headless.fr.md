> 🇬🇧 [English version](headless.md) · [← README](../../README.fr.md) · [Documentation](../../README.fr.md#documentation)

# Modèles pour headless.exe

[`pybridge/headless/run-headless.ps1`](../../pybridge/headless/run-headless.ps1) exécute un script x64dbg sans interface :

```powershell
.\pybridge\headless\run-headless.ps1 -Template api-log -Target C:\Windows\System32\whoami.exe
.\pybridge\headless\run-headless.ps1 -Template trace-export -Target .\programme.exe -Arch x32
```

Fonctionnement du lanceur :

1. remplace dans le modèle `%TARGET%` (chemin complet de la cible), `%MODULE%` (nom du fichier), `%OUT%` (dossier de sortie) et `%BITS%` (64 ou 32) ;
2. crée `out\<modèle>-<date>\` avec le script final (`script.txt`) et un **dossier de configuration isolé** : les `settingset` du modèle ne modifient pas votre configuration ;
3. lance `headless.exe -userdir ... -cf script.txt`, affiche et enregistre le journal (`headless.log`) ;
4. ferme `headless.exe` quand le script affiche `[template] done`, quand le programme débogué s'est terminé, ou après `-TimeoutSeconds` (300 par défaut).

| Modèle | Ce qu'il fait | Fichiers produits |
|---|---|---|
| `api-log` | journalise les appels d'API et leurs arguments sans jamais arrêter le programme | `headless.log` (lignes `[api]`) |
| `trace-export` | trace 50 000 instructions depuis le point d'entrée et les exporte | `trace.trace64`, `trace.json`, `trace.csv`, `trace.log` (Tenet) |
| `dump-module` | sauvegarde le module principal et un minidump complet au point d'entrée | `<module>.mem`, `process.dmp` |
| `break-on-file` | s'arrête seulement quand le programme ouvre un fichier `.txt`, puis journalise l'appel, sauvegarde la pile et écrit un minidump ; se termine proprement si aucun fichier ne correspond | `stack.bin`, `at_createfile.dmp` |

Les modèles lisent les arguments avec `arg.get(n)` et fonctionnent donc en 64 et 32 bits. Les breakpoints sont posés dans `kernelbase.dll`, où se trouve le vrai code des API (les programmes récents l'appellent directement ; `kernel32` ne fait que rediriger).

## Écrire son propre modèle

Un modèle est un script x64dbg ordinaire :

```
// commentaire (ou ;)
settingset Events, EntryBreakpoint, 1             // s'arrêter au point d'entrée
init "%TARGET%"                                    // lancer la cible, le script attend la pause
bp kernelbase.VirtualProtect
bpcond kernelbase.VirtualProtect, "arg.get(2) == 40"   // ne s'arrêter que si PAGE_EXECUTE_READWRITE
erun                                               // continuer ; le script reprend à la prochaine pause
cmp $pid, 0                                        // $pid = 0 : le programme s'est terminé
je fin
savedata "%OUT%\zone.bin", arg.get(0), arg.get(1)
fin:
log "[template] done"
```

Format des textes de log : `{x:rax}` hexadécimal, `{d:...}` décimal, `{p:...}` pointeur, `{a:addr}` adresse avec symbole, `{utf16@addr}` / `{utf8@addr}` chaîne, `{i:addr}` instruction. Voir la [documentation des commandes](https://help.x64dbg.com/en/latest/commands/).
