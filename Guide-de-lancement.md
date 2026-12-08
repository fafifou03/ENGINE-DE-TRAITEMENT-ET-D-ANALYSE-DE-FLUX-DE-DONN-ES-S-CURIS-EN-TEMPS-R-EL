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

Tapez un numéro puis Entrée. Commencez par le choix **1** pour montrer le fonctionnement du projet de bout en bout. Les choix **2 à 5** ouvrent les modules du cahier des charges. Dans un module, tapez **0** pour revenir au menu principal. Au menu principal, **0** quitte le programme.

| Choix principal | Fonctionnalités à tester dans le sous-menu | Repère pour la soutenance |
| --- | --- | --- |
| 1 - Analyse complète | Exécution directe sur les trois journaux, puis export des deux rapports JSON. | 9 000 lignes lues, 8 633 événements analysés et 6 alertes. |
| 2 - Module 1 | 1. Lire les lignes brutes, leur dictionnaire et leur tuple de connexion. 2. Simuler 20 000 lignes et mesurer le pic mémoire. | Repérez les trois valeurs du tuple : IP, port et protocole. |
| 3 - Module 2 | 1. Comparer deux exemples avant et après transformation. 2. Voir les premiers événements normalisés. 3. Compter les rejets. 4. Exclure une IP. | Le premier exemple normalise le niveau et l’utilisateur. Le second présente une IP invalide. Pour le filtre, Entrée accepte l’IP proposée et laisse 4 alertes. |
| 4 - Module 3 | 1. Examiner les statistiques. 2. Comparer les ensembles d’IP. 3. Détecter la force brute. | 32 adresses dans la différence symétrique et deux alertes de force brute. Comparez les comptes visés, la longueur des séries et leur issue. |
| 5 - Module 4 | 1. Choisir une règle ou toutes les règles. 2. Afficher l’audit. 3. Exporter les rapports JSON. | Ouvrez `reports/rapport_securite.json` et `reports/rapport_audit.json`. Dans le sélecteur de règles, 0 lance toutes les règles. |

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
