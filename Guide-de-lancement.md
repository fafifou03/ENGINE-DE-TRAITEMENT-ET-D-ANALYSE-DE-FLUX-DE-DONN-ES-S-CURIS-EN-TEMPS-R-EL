# Guide de lancement et de test du projet

Préparez l’environnement avant la soutenance. Le jour de la présentation, commencez à « Ouvrir le menu » et gardez le notebook ouvert pour montrer les graphiques.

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

## Ouvrir le menu

Depuis le dossier contenant `main.py`, lancez :

```bash
python main.py
```

Tapez le numéro choisi, puis Entrée. Après chaque résultat, le menu revient. Les options ci-dessous peuvent être montrées dans l’ordre ou séparément.

| N° | Manipulation | Résultat à montrer sur les données fournies |
| --- | --- | --- |
| 1 | Lire les lignes brutes | Cinq lignes au format d’origine. Montrez les champs séparés par `\|`. |
| 2 | Voir les événements normalisés | Cinq événements prêts à analyser. Repérez l’utilisateur `rose` et la catégorie `auth_succes` dans le premier. |
| 3 | Compter les lignes | 9 000 lignes lues et 8 633 événements analysés. Les rejets comprennent 127 lignes vides ou commentaires, 110 lignes illisibles et 130 lignes invalides. |
| 4 | Afficher les statistiques | Répartition par niveau, par catégorie et classement des utilisateurs. |
| 5 | Comparer les IP | 31 IP actives, 5 sur liste noire, 2 communes et 32 présentes dans exactement un des deux ensembles. |
| 6 | Tester les règles | Dans le sous-menu, choisissez une règle ou tapez 0 pour les tester toutes. Ensemble, elles produisent 6 alertes. Repérez les six échecs sur `root` suivis d’une réussite depuis `198.51.100.23`. |
| 7 | Exclure une IP | Appuyez sur Entrée pour utiliser `198.51.100.23`. Il reste 4 alertes. Ce filtre s’applique uniquement à ce passage. |
| 8 | Afficher l’audit | Montrez le nom, le type et l’aperçu d’une variable inspectée pendant l’analyse. |
| 9 | Simuler un flux | 20 000 lignes simulées par défaut. Montrez la durée et le pic mémoire, qui varient selon la machine. |
| 10 | Exporter les rapports | Ouvrez les fichiers annoncés : `reports/rapport_securite.json` contient les alertes et `reports/rapport_audit.json` les informations d’exécution. |
| 0 | Quitter le menu principal | Retour au terminal. |

Pour expliquer la lecture en flux, ouvrez le graphique mémoire de la section 2.4 du notebook. Pour expliquer le déclenchement d’une alerte, utilisez la fenêtre de cinq échecs consécutifs sur 120 secondes illustrée en section 4.3.

Pour ouvrir le menu sur un fichier précis, lancez `python main.py --menu data/serveur_web.log`. La commande `python main.py --complet` exécute toute l’analyse et exporte les deux rapports en un seul passage.

## Vérifier la qualité du projet

```bash
python -m pytest -q
python -m flake8 main.py log_engine tests
python -m mypy main.py log_engine tests
```

Les résultats attendus sont **95 tests réussis**, aucune remarque de `flake8` et **20 fichiers analysés sans erreur** par `mypy`. Pour expliquer un test concret, ouvrez `test_success_for_another_user_keeps_attack_unconfirmed` dans `tests/test_aggregation.py`. Il vérifie qu’une réussite de Bob après des échecs sur un autre utilisateur conserve l’alerte par IP sans déclarer ce compte compromis.

## Se répartir la démonstration à quatre

| Membre | Passage proposé |
| --- | --- |
| Fares | Lancer la commande principale, présenter les trois fichiers d’entrée et montrer le test de volume. |
| Sami | Suivre une ligne dans le parseur et le pipeline, puis expliquer les rejets et l’aperçu. |
| Mathys | Expliquer les ensembles d’IP, la détection de force brute et le passage de six à quatre alertes. |
| Lucas | Montrer les deux rapports JSON, le graphique mémoire et les résultats des vérifications. |
