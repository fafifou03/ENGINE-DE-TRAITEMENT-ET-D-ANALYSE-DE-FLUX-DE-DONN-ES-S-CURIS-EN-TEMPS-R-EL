# Moteur de traitement et d'analyse de flux de logs sécurisé

Projet final Python - ING3 - Équipe : Fares ZRIBI (`fafifou03`),  Sami DJELLOUL(`Sialmm`),  Mathys LAMA (`tthysma`), Lucas MESSOUD (`LUCAS-info`).

[Guide de lancement et de test du projet](Guide-de-lancement.md)

Plateforme en ligne de commande qui ingère, filtre, transforme et analyse de
gros journaux de logs système/réseau **sans jamais charger les fichiers entiers
en mémoire**, puis applique des règles de sécurité (force brute, liste noire,
rafales d'erreurs...) et exporte un rapport d'analyse et un rapport d'audit.

## Installation

Utilisez **Python 3.14** pour installer toutes les dépendances et exécuter le notebook. Vérifiez la version avec `python --version` avant de créer le venv. Version testée : Python 3.14.5.

Le projet s'exécute dans un environnement virtuel isolé. Toutes les
dépendances (y compris Jupyter, pytest, flake8 et mypy) sont figées dans
`requirements.txt`.

Windows (PowerShell) :

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```



Remarques :

- le code est compatible **Python 3.10+** (il utilise `match-case`) ; les
  versions de `requirements.txt` ont été figées avec Python 3.14 ;
- le moteur lui-même (`main.py` et `log_engine/`) n'utilise que la
  bibliothèque standard ; les dépendances servent au rapport (Jupyter,
  matplotlib) et au contrôle qualité (pytest, flake8, mypy) ;
- sous Windows, placer le dépôt dans un dossier au chemin court : JupyterLab
  contient des fichiers aux noms très longs et son installation échoue si le
  chemin complet dépasse 260 caractères.

## Utilisation

Au menu principal, le choix 1 lance toute l’analyse. Les choix 2 à 5 ouvrent respectivement les modules d’ingestion, de transformation, d’agrégation et de règles/audit.

```bash
python main.py                                # ouvre le menu numéroté
python main.py --complet                      # analyse complète du jeu fourni
python main.py --preview 5                    # + aperçu des enregistrements
python main.py data/serveur_web.log -t 4      # un fichier, seuil de 4 échecs
python main.py --rules force_brute liste_noire
python main.py --ignore-ip 10.0.0.5 10.0.0.6  # exclure des adresses
python main.py --simulate 200000 --memory     # flux simulé + pic mémoire
python main.py --help                         # toutes les options
```

Les rapports sont écrits dans `reports/` :

- `rapport_securite.json` : compteurs, ensembles d'IP, alertes ;
- `rapport_audit.json` : variables en mémoire vues par `globals()` / `locals()`.

Le jeu de données de test est fourni dans `data/`. Il peut être régénéré à
l'identique (graine aléatoire fixe), ou remplacé par un gros fichier :

```bash
python -m log_engine.simulator                          # régénère data/
python -m log_engine.simulator -o essai.big.log -n 500000
```

## Rapport

Le rapport illustré est le notebook [rapport.ipynb](<rapport format NoteBook et architecture du projet/rapport.ipynb>) (déjà exécuté,
résultats et graphiques inclus). Pour le rejouer :

```bash
jupyter notebook "rapport format NoteBook et architecture du projet/rapport.ipynb"
```

## Tests et qualité

```bash
python -m pytest
python -m flake8 main.py log_engine tests
python -m mypy main.py log_engine tests
```

## Architecture

[Consulter l’architecture du projet](<rapport format NoteBook et architecture du projet/architecture.md>)

```
.
├── main.py                 point d'entrée : pilote tout le pipeline (argparse)
├── requirements.txt        environnement figé
├── setup.cfg               configuration flake8 / mypy / pytest
├── log_engine/             package Python
│   ├── config.py           constantes et valeurs par défaut
│   ├── exceptions.py       exceptions propres au moteur
│   ├── models.py           types : LogRecord (dict), tuples nommés
│   ├── ingestion.py        Module 1 : générateurs (yield, yield from), parsing
│   ├── pipeline.py         Module 2 : filter / map / lambda, match-case
│   ├── aggregation.py      Module 3 : defaultdict, set / frozenset, force brute
│   ├── rules.py            Module 4 : apply_security_rules(*args, **kwargs)
│   ├── audit.py            Module 4 : introspection globals() / locals()
│   ├── reporting.py        affichage console, export JSON
│   └── simulator.py        générateur du jeu de données de test
├── data/                   3 fichiers de logs + blacklist.txt
├── tests/                  tests pytest (unitaires et de bout en bout)
└── rapport format NoteBook et architecture du projet/
    ├── rapport.ipynb       rapport de fonctionnement
    └── architecture.md       description des modules et du flux de données
```

Le traitement est une chaîne d'itérateurs paresseux ; seule l'agrégation
consomme le flux, une ligne à la fois :

```
fichiers -> read_log_sources -> nettoyage -> parsing -> normalisation
         -> validation -> routage -> aggregate -> règles -> rapports
```

## Format d'une ligne de log

```
horodatage          | niveau | ip:port/protocole      | utilisateur | payload
2026-11-02T08:31:27 | ERROR  | 203.0.113.45:51514/TCP | admin       | {"event": "login_failed", "code": 401}
```

Les horodatages sans fuseau sont interprétés en UTC. Les décalages explicites sont convertis en UTC.

Le payload est un objet JSON, un tableau JSON décrivant une connexion
(`["10.0.0.6", 22, "TCP"]`) ou une chaîne brute.

## Correspondance avec le cahier des charges

| Exigence | Implémentation |
|---|---|
| Générateur `yield` lisant un fichier ligne par ligne | `ingestion.read_log_file` |
| Sous-générateur multi-sources avec `yield from` | `ingestion.read_log_sources`, `main.open_stream` |
| Ligne parsée en dictionnaire aux types variés | `ingestion.parse_line`, `models.LogRecord` |
| Tuples pour les métadonnées fixes `(IP, port, protocole)` | `models.Connection`, `ingestion.parse_connection` |
| `filter()` + `lambda`, `filter(None, ...)` | `pipeline.build_pipeline` |
| `map()` + fonction de normalisation, f-strings | `pipeline.normalize_record`, `pipeline.format_record` |
| `match-case` : chaîne brute, dictionnaire, tuple | `pipeline.route_log` |
| `set` des IP uniques en erreur | `aggregation.aggregate` (`error_ips`) |
| `frozenset` de la liste noire, opérations `\| & - ^` | `aggregation.load_blacklist`, `aggregation.compare_with_blacklist` |
| `defaultdict` pour compter sans `KeyError` | `aggregation.Aggregates` |
| Force brute : `while` + `for`, `break`, `continue`, `else` | `aggregation.detect_brute_force` |
| `apply_security_rules(*args, **kwargs)` | `rules.apply_security_rules` |
| Audit `globals()` / `locals()` exporté | `audit.build_audit_report`, appelé dans `main.run` |

## Jeu de données de test

Trois fichiers de 3 000 lignes simulent trois serveurs sur la même matinée.
Environ 4 % des lignes sont volontairement inexploitables (vides, illisibles,
IP ou port invalides) et 6 % sont valides mais mal formatées. Cinq scénarios
connus à l'avance y sont injectés :

| Scénario | Adresse | Résultat attendu |
|---|---|---|
| Force brute sur `admin` (8 échecs en ~20 s) | `203.0.113.45` (liste noire) | alertes `force_brute` et `liste_noire` |
| Force brute sur `root` qui réussit, puis rebond SSH/RDP | `198.51.100.23` | `force_brute` CRITICAL, `ports_sensibles` |
| Balayage de chemins sensibles (25 erreurs 403) | `203.0.113.99` (liste noire) | `liste_noire`, `rafale_erreurs` |
| Utilisateur étourdi : 3 échecs puis réussite | `192.168.1.17` | aucune alerte (sous le seuil) |
| Compte de service : 6 échecs espacés de 90 s | `10.0.0.9` | aucune alerte (hors fenêtre de temps) |

Toutes les adresses « externes » appartiennent aux plages réservées à la
documentation (RFC 5737).
