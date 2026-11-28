# Guide de démonstration du moteur de logs

Le moteur lit des journaux système et réseau, transforme les lignes valides en événements Python, puis calcule des statistiques et produit des alertes et deux rapports JSON. La démonstration suit une ligne depuis le fichier jusqu’au résultat du moteur.

## Lancer le projet sous Windows

Ouvrez PowerShell et exécutez ces commandes. Si vous travaillez déjà dans une copie extraite du ZIP, placez-vous dans le dossier qui contient `main.py` et commencez à la troisième commande.

```powershell
git clone --branch main https://github.com/fafifou03/ENGINE-DE-TRAITEMENT-ET-D-ANALYSE-DE-FLUX-DE-DONN-ES-S-CURIS-EN-TEMPS-R-EL.git log-engine
cd log-engine
python --version
python -m venv .venv
.\.venv\Scripts\python.exe -m main --preview 5
```

La commande de démonstration fonctionne avec la bibliothèque standard. Elle a été vérifiée avec Python 3.11. Pour exécuter les tests dans le même environnement, installez la version de `pytest` indiquée dans `requirements.txt`.

```powershell
.\.venv\Scripts\python.exe -m pip install pytest==9.2.0
.\.venv\Scripts\python.exe -m pytest -q
```

Les 90 tests fournis ont réussi lors de la vérification. Pour rejouer le notebook et installer l’environnement complet, le README d’origine indique que les dépendances ont été figées avec Python 3.14. Créez alors le venv avec Python 3.14, puis lancez `python -m pip install -r requirements.txt` et `python -m notebook notebooks/rapport.ipynb` depuis ce venv. Le notebook contient déjà des graphiques et des résultats enregistrés.

## Déroulé de la démonstration

1. Lancez `main` avec `--preview 5`. Montrez une ligne normalisée, puis les compteurs **9 000 lignes lues**, **8 633 événements analysés** et **6 alertes**. Les 367 lignes écartées se répartissent en 127 lignes vides ou commentaires, 110 lignes illisibles et 130 lignes invalides.
2. Montrez l’alerte `force_brute` pour `198.51.100.23`. Le jeu de démonstration contient six échecs rapprochés suivis d’une réussite. Le programme classe ce scénario `CRITICAL`. Ouvrez `reports/rapport_securite.json` pour retrouver la section `alertes`, puis `reports/rapport_audit.json` pour montrer les types et les aperçus de variables inspectées.
3. Rejouez l’analyse en excluant cette IP. Sur les mêmes fichiers, le moteur lit toujours 9 000 lignes et affiche **4 alertes**. Le dossier de sortie distinct conserve les rapports du premier passage.

   ```powershell
   .\.venv\Scripts\python.exe -m main --ignore-ip 198.51.100.23 --report-dir reports/filtre
   ```

4. S’il reste du temps, lancez un flux simulé et montrez la mesure `Pic mémoire`. Cette commande traite 20 000 lignes simulées. La mesure du pic varie selon l’environnement.

   ```powershell
   .\.venv\Scripts\python.exe -m main --simulate 20000 --memory --report-dir reports/simulation
   ```

## Répartition proposée pour un oral de huit minutes

| Intervenant | Temps | Ce qu’il montre et explique |
| --- | --- | --- |
| 1 | 2 min | Lance la démo. Dans `ingestion.py`, montre `read_log_file`, `read_log_sources` et une ligne découpée en horodatage, niveau, connexion, utilisateur et charge utile. Explique `yield`, `yield from` et le tuple de connexion. |
| 2 | 2 min | Suit la ligne dans `pipeline.py`. Dans `build_pipeline`, montre `filter(None, ...)`, une `lambda` de validation, `map(normalize_record, ...)` et le routage `match-case`. Donne l’exemple d’un port hors limites qui est rejeté. |
| 3 | 2 min | Montre les statistiques à l’écran et `aggregate` dans `aggregation.py`. Explique `defaultdict(int)`, l’intersection entre IP actives et liste noire, puis déroule une fenêtre de cinq échecs dans `detect_brute_force`. |
| 4 | 2 min | Montre `apply_security_rules` dans `rules.py` et les deux rapports. Explique comment `main.py` passe les règles, les paramètres et les portées au moteur et à l’audit. Rejoue le filtre sur l’IP si le temps le permet. |

Adaptez les rôles aux contributions réelles de chacun. L’énoncé écrit prévoit un trinôme. Vérifiez que le passage à quatre correspond bien au format convenu avec votre enseignant.

## Questions à répéter à quatre

**À quel moment le programme lit-il les fichiers ?** Le générateur suspend son exécution après chaque `yield`. L’agrégation demande les événements un par un et déclenche ainsi la lecture et les transformations. Pour l’aperçu, `islice` s’arrête après les premiers événements demandés.

**Que gagne-t-on avec `filter` et `map` ?** Ils construisent des itérateurs. Ici, `filter` écarte des éléments, par exemple les lignes vides ou les IP invalides. `map` transforme chaque élément, par exemple en appliquant `normalize_record` ou en ajoutant sa catégorie.

**Quels objets restent en mémoire ?** Le moteur conserve des compteurs, des ensembles d’IP et des historiques d’authentification. Chaque historique est borné à 10 000 événements par IP. Le nombre d’IP et d’utilisateurs distincts peut faire augmenter la mémoire utilisée.

**Comment fonctionne le `else` du `for` de détection ?** Si une tentative réussit, `break` coupe la vérification et la recherche repart après cette réussite. Le `else` s’exécute lorsque toute la fenêtre a été parcourue, ce qui signifie que toutes ses tentatives ont échoué. Le code compare ensuite leur durée à la fenêtre configurée. Le `else` du `while` s’exécute quand la recherche s’achève sans que la boucle ait été interrompue par une détection.

**À quoi servent `*args`, `**kwargs`, `globals()` et `locals()` ?** `*args` reçoit les fonctions de détection à appliquer et `**kwargs` contient les paramètres nommés transmis aux règles, comme le seuil. `globals()` et `locals()` fournissent les portées globale et locale à l’audit. La taille indiquée pour une variable est une mesure de l’objet lui-même, tandis que `--memory` affiche le pic suivi par `tracemalloc` pendant l’analyse.

**Comment expliquer l’aide de l’IA ?** Choisissez chacun un exemple que vous connaissez. Dites ce que l’outil vous a proposé, ce que vous avez vérifié ou changé, et montrez une entrée et un test qui permettent de contrôler le résultat. Pour les générateurs, `match-case`, les boucles `else` ou les règles, refaites le raisonnement à la main sur quelques événements avant l’oral.

## Examiner l’historique Git

Depuis le clone du dépôt, cette commande affiche séparément la date d’auteur et la date d’enregistrement de chaque commit.

```powershell
git log --reverse --format="%h %as %cs %an %s"
```

Le premier commit vient du dépôt GitHub. Les vingt suivants constituent l’import reconstitué du ZIP, avec des dates d’auteur et d’enregistrement indicatives du 16 au 28 novembre 2026. [La répartition des lots d’import](CONTRIBUTIONS.md) associe cinq commits à chaque membre pour faciliter la relecture et la préparation de l’oral.
