# Architecture du projet

Le moteur analyse des journaux système et réseau depuis la ligne de commande. Pour observer chaque étape sur le jeu fourni, ouvrez le [rapport Jupyter](../rapport.ipynb). Pour lancer la démo, suivez le [guide de lancement et de test](../../Guide-de-lancement.md).

## Parcours d’une ligne de log

| Étape | Module | Rôle |
| --- | --- | --- |
| 1. Choisir les sources | [main.py](../../main.py) | Lit les arguments et ouvre les fichiers de `data/` ou le flux fourni par le [simulateur](../../log_engine/simulator.py). |
| 2. Lire et parser | [ingestion.py](../../log_engine/ingestion.py) | Lit les fichiers ligne par ligne et transforme chaque ligne exploitable en dictionnaire. La connexion est représentée par un tuple IP, port et protocole. |
| 3. Nettoyer et classer | [pipeline.py](../../log_engine/pipeline.py) | Normalise les champs, filtre les entrées invalides et attribue une catégorie à chaque événement. |
| 4. Agréger | [aggregation.py](../../log_engine/aggregation.py) | Consomme le flux, compte les événements et conserve les ensembles d’IP ainsi qu’un historique d’authentification borné par IP. |
| 5. Détecter | [rules.py](../../log_engine/rules.py) | Applique les règles choisies aux données agrégées et classe les alertes par gravité. |
| 6. Restituer | [reporting.py](../../log_engine/reporting.py) et [audit.py](../../log_engine/audit.py) | Affiche les résultats et écrit deux fichiers JSON dans `reports/`. Le premier présente les événements et les alertes, le second décrit l’état d’exécution du programme. |

Les types partagés sont définis dans [models.py](../../log_engine/models.py), les paramètres par défaut dans [config.py](../../log_engine/config.py) et les exceptions du moteur dans [exceptions.py](../../log_engine/exceptions.py). Les [tests](../../tests/) couvrent les modules et le parcours complet depuis la commande principale.
