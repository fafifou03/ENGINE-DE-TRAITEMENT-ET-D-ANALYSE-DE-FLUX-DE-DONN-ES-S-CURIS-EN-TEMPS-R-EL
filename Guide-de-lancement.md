# Guide de lancement du projet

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
