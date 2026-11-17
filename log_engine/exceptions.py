"""Exceptions propres au moteur.

Avoir nos propres classes permet d'attraper précisément les erreurs
"métier" (fichier absent, ligne mal formée) sans masquer les vrais bugs
avec un ``except Exception`` trop large.
"""


class LogEngineError(Exception):
    """Classe de base de toutes les erreurs du moteur."""


class LogSourceError(LogEngineError):
    """Source de logs introuvable ou illisible."""


class LogParseError(LogEngineError, ValueError):
    """Ligne de log qui ne respecte pas le format attendu."""
