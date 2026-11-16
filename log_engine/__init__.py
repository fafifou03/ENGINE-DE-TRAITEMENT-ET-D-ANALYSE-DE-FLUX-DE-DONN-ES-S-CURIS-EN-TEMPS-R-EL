"""Moteur de traitement et d'analyse de flux de logs sécurisé.

Le package est découpé en modules qui suivent le cahier des charges :

* ``ingestion``   - Module 1 : générateurs de lecture et parsing ;
* ``pipeline``    - Module 2 : filter / map / lambda et match-case ;
* ``aggregation`` - Module 3 : ensembles, defaultdict, force brute ;
* ``rules``       - Module 4 : moteur de règles (*args / **kwargs) ;
* ``audit``       - Module 4 : introspection via globals() / locals().

Les modules ``simulator`` (jeu de données de test) et ``reporting``
(affichage et export) complètent l'ensemble. Le point d'entrée est le
fichier ``main.py`` à la racine du dépôt.
"""

__version__ = "1.0.0"
