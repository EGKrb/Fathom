> 🇬🇧 [English version](triton.md) · [← README](../../README.fr.md) · [Documentation](../../README.fr.md#documentation)

# Exécution symbolique : Triton

Le **plugin Triton** ([`triton/`](../../triton/README.md)) apporte dans Fathom [Triton](https://github.com/JonathanSalwan/Triton), la bibliothèque d'analyse binaire dynamique de Jonathan Salwan et Quarkslab : **exécution symbolique**, **analyse de teinte** (taint) et **résolution SMT** avec Z3, par les commandes `sym.*` et `taint.*`, sur deux sources :

- **le débogué** (`sym.start`) : Triton part de l'état du thread courant, lit la mémoire du processus quand il en a besoin et exécute le code lui-même : le débogué **ne bouge pas** ;
- **une trace enregistrée** (`sym.trace`, `.ftt` ou `.trace64` / `.trace32`) : chaque instruction enregistrée est rejouée avec les valeurs de la trace, ce qui permet d'analyser après coup une exécution réelle (appels d'API et autres threads compris).

À quoi ça sert : trouver **l'entrée qui passe une vérification** (numéro de série, mot de passe, valeur magique) et l'écrire dans le débogué, prendre **l'autre côté d'un branchement**, voir **d'où vient une valeur**, **simplifier une arithmétique obscurcie** (MBA), **suivre une entrée** dans le code.

```
sym.start                       // à l'entrée de check(serial) : une session Triton sur l'état courant
sym.mem rcx, 8, serial          // les 8 octets du numéro de série deviennent des variables serial_0..serial_7
sym.run                         // Triton exécute check() jusqu'à son retour (le débogué reste ici)
sym.solve eax, 1                // Z3 : le numéro pour lequel check() renvoie 1 (octets et texte dans le journal)
sym.apply                       // écrit dans le débogué : check() exécutée nativement renvoie maintenant 1
sym.branches                    // les branchements qui dépendaient du numéro ; sym.flip n prend l'autre côté
sym.synth eax                   // (x ^ y) + 2 * (x & y)  ->  (y + x) & 0xffffffff
```

| Commande | Effet |
|---|---|
| `sym.start` / `sym.trace fichier[, seq[, thread]]` / `sym.stop` / `sym.info` | une session sur le thread courant du débogué / sur une trace à partir de l'instruction `seq` / fin / état |
| `sym.reg reg[, nom]`, `sym.mem adresse, taille[, nom]`, `sym.memvar adresse, taille[, nom]` | rend symbolique un registre, des octets (une variable chacun) ou un entier de 1 à 8 octets |
| `taint.reg`, `taint.mem`, `untaint.*`, `sym.concrete` | teinte / déteint, retire les données symboliques |
| `sym.step [nombre]`, `sym.run [fin[, nombre]]` | exécute ; sans `fin`, jusqu'au retour de la fonction courante (débogué) ou à la fin de la trace du thread |
| `sym.expr`, `sym.smt`, `sym.synth`, `sym.slice` `reg \| adresse[, taille]` | l'expression (simplifiée par Z3), en SMT-LIB, synthétisée, les instructions dont elle provient |
| `sym.vars`, `sym.branches`, `sym.list [nombre]`, `sym.mark` / `sym.unmark` | variables symboliques, branchements symboliques, instructions sur des données symboliques / teintées (commentées dans le désassemblage) |
| `sym.solve cible, valeur[, taille]`, `sym.flip n`, `sym.reach adresse`, `sym.apply` | l'entrée pour une valeur / l'autre côté d'un branchement / une adresse ; l'écrit dans le débogué |

Les arguments sont évalués dans l'état de la session (les registres après `sym.run` ou à la position de la trace). Triton s'arrête aux appels système (il n'exécute pas le noyau : pour un programme entier, l'émulateur est l'outil) et suit un seul thread. Z3 4.16 est livré en `libz3.dll` à côté du plugin ; Triton, Capstone 5.0.7 et Z3 sont compilés et épinglés par [`triton/build.ps1`](../../triton/build.ps1). Documentation complète (en anglais) : [`triton/README.md`](../../triton/README.md).

Le plugin trouve et simplifie aussi le **code virtualisé** dans les traces (`vm.detect`, `vm.simplify` : la méthode de VMHunt), voir la section suivante.

Test automatique : [`triton/tests/test_triton.py`](../../triton/tests/test_triton.py) (headless, x64 et x32, 20 assertions : un numéro de série résolu, appliqué et accepté nativement, un branchement inversé, une expression MBA synthétisée en `x + y`, la teinte, une trace enregistrée rejouée et son numéro résolu).
