# Guide de lancement et de test du projet

Préparez l’environnement avant la soutenance. Le jour de la présentation, commencez à « Suivre un événement » et gardez le notebook ouvert pour montrer les graphiques.

## Python

Pour utiliser le moteur et le rapport Jupyter dans le même environnement, installez Python 3.14 avec `pip` et le module `venv`. La version vérifiée est Python 3.14.5. La commande `python --version` permet de vérifier la version utilisée par votre terminal.

## Fichiers du projet

Récupérez le dépôt avec Git ou téléchargez et extrayez son archive ZIP. Ouvrez un terminal dans le dossier contenant `main.py` et `requirements.txt`. Pour l’analyse par défaut, conservez le dossier `data/` fourni. Le programme doit pouvoir y lire les journaux et écrire ses rapports dans `reports/`.

## Environnement virtuel et dépendances

Le moteur en ligne de commande utilise la bibliothèque standard de Python. Pour disposer également de Jupyter, des graphiques et des outils de test, installez les dépendances de `requirements.txt` dans un environnement virtuel. Une connexion Internet est nécessaire pour télécharger les paquets si vous ne les avez pas déjà en cache.

Sous Windows, depuis la racine du projet dans PowerShell :

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Sous macOS ou Linux, avec Python 3.14 installé :

```bash
python3.14 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

Pour utiliser les commandes courtes ci-dessous, activez le venv dans le terminal avec `.\.venv\Scripts\Activate.ps1` sous PowerShell ou `source .venv/bin/activate` sous macOS ou Linux. Si PowerShell bloque l’activation, remplacez `python` par `.\.venv\Scripts\python.exe` dans chaque commande.

Avant l’oral, ouvrez le rapport dans un deuxième terminal où le venv est également actif. Les graphiques sont déjà enregistrés. Pour vérifier le notebook sur votre machine, utilisez la commande de redémarrage du noyau et de réexécution de toutes les cellules dans Jupyter.

```bash
python -m notebook "rapport format NoteBook et architecture du projet/rapport.ipynb"
```

## Suivre un événement du fichier au terminal

Depuis la racine du dépôt, lancez la démo complète.

```bash
python main.py --preview 5
```

Montrez la première ligne de l’aperçu. On y retrouve l’utilisateur `rose`, l’adresse `192.168.1.27` et la catégorie `auth_succes`. Dans le notebook, les sections 2 et 3 permettent de suivre ce trajet. `read_log_file` fournit une ligne à la demande avec `yield`, et `yield from` enchaîne les fichiers. Le parseur sépare les cinq champs. Le pipeline normalise les valeurs avec `map`, écarte les entrées invalides avec `filter` et attribue une catégorie avec `match-case`.

Revenez au terminal. Sur **9 000 lignes lues**, le moteur analyse **8 633 événements**. Expliquez l’écart en montrant les trois compteurs de rejet : 127 lignes vides ou commentaires, 110 lignes illisibles et 130 lignes invalides.

## Expliquer une alerte puis tester un filtre

La démo produit **6 alertes**. Prenez celle de `198.51.100.23` : six échecs rapprochés sur `root` sont suivis d’une connexion réussie à ce compte. Dans la section 4.3 du notebook, montrez comment une fenêtre de cinq échecs consécutifs en 120 secondes déclenche la détection. La réussite suivante explique la gravité `CRITICAL` dans ce scénario simulé.

Relancez ensuite la même analyse en excluant cette IP.

```bash
python main.py --ignore-ip 198.51.100.23 --report-dir reports/filtre
```

Vous devez retrouver **9 000 lignes lues et 4 alertes**. La règle de force brute et celle des ports sensibles concernaient toutes les deux l’adresse exclue. Le sous-dossier `filtre` permet de comparer les deux exécutions.

## Montrer les statistiques et les rapports

- Ouvrez `reports/rapport_securite.json`. Montrez `alertes`, puis `comparaison_liste_noire`. Sur les trois journaux fournis, 31 IP sont actives, 5 sont sur liste noire et 2 appartiennent aux deux ensembles. La différence symétrique contient donc **32 IP** (31 + 5 − 2 × 2). La section 4.2 du notebook illustre les quatre opérations ensemblistes.
- Ouvrez `reports/rapport_audit.json`. Dans `portee_locale`, choisissez une variable et montrez son nom, son type et son aperçu. Dans la section 5 du notebook, expliquez que `*args` reçoit les fonctions de détection, que `**kwargs` transmet leurs paramètres et que `locals()` et `globals()` fournissent les deux portées inspectées.

## Démontrer la lecture en flux

```bash
python main.py --simulate 20000 --memory --report-dir reports/simulation
```

Montrez **20 000 lignes lues** et la ligne « Pic mémoire ». Ouvrez ensuite le graphique de la section 2.4 du notebook. Pour 100 000 lignes, l’essai enregistré mesure environ **109 Mo** en chargeant les listes, contre **4 Mo** avec les générateurs. Le pic exact varie selon la machine. Les compteurs et les historiques par IP occupent toujours de la mémoire.

## Vérifier la qualité du projet

```bash
python -m pytest -q
python -m flake8 main.py log_engine tests
python -m mypy main.py log_engine tests
```

Les résultats attendus sont **93 tests réussis**, aucune remarque de `flake8` et **20 fichiers analysés sans erreur** par `mypy`. Pour expliquer un test concret, ouvrez `test_success_for_another_user_keeps_attack_unconfirmed` dans `tests/test_aggregation.py`. Il vérifie qu’une réussite de Bob après des échecs sur un autre utilisateur conserve l’alerte par IP sans déclarer ce compte compromis.

## Se répartir la démonstration à quatre

| Membre | Passage proposé |
| --- | --- |
| Fares | Lancer la commande principale, présenter les trois fichiers d’entrée et montrer le test de volume. |
| Sami | Suivre une ligne dans le parseur et le pipeline, puis expliquer les rejets et l’aperçu. |
| Mathys | Expliquer les ensembles d’IP, la détection de force brute et le passage de six à quatre alertes. |
| Lucas | Montrer les deux rapports JSON, le graphique mémoire et les résultats des vérifications. |
