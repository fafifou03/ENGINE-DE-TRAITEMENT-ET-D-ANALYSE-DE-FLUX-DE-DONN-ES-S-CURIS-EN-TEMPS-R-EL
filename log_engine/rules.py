"""Module 4 - Moteur de règles de sécurité modulaire.

Une règle est une simple **fonction**. Comme les fonctions sont des
objets de première classe en Python, on peut les ranger dans un
dictionnaire, les passer en argument et les appeler plus tard : c'est
ce que fait ``apply_security_rules``. Ajouter une règle revient donc à
écrire une fonction, sans toucher au moteur.

Convention : une règle reçoit toute la configuration par mots-clés,
prend les paramètres qui la concernent et ignore les autres (``**_``).
"""

import logging
from collections.abc import Mapping
from typing import Any

from log_engine.aggregation import Aggregates, detect_brute_force
from log_engine.config import (
    DEFAULT_BRUTE_FORCE_THRESHOLD,
    DEFAULT_BRUTE_FORCE_WINDOW,
    DEFAULT_MAX_ERRORS_PER_IP,
    DEFAULT_MAX_REJECTED_RATIO,
    SENSITIVE_PORTS,
    SEVERITY_RANK,
)
from log_engine.models import Alert, SecurityRule

logger = logging.getLogger(__name__)


# ----------------------------------------------------------------------
# Fonction maître
# ----------------------------------------------------------------------
def apply_security_rules(*args: SecurityRule, **kwargs: Any) -> list[Alert]:
    """Applique un nombre variable de règles de sécurité.

    Args:
        *args: les fonctions de sécurité à exécuter, dans l'ordre.
        **kwargs: paramètres de configuration dynamiques, transmis tels
            quels à chaque règle (``stats=...``, ``threshold=5``,
            ``blacklist=...``, etc.).

    Returns:
        Toutes les alertes, de la plus grave à la moins grave.

    Raises:
        TypeError: si un des arguments positionnels n'est pas appelable.
    """
    alerts: list[Alert] = []

    for rule in args:
        if not callable(rule):
            raise TypeError(f"règle non appelable : {rule!r}")

        name = getattr(rule, "__name__", type(rule).__name__)
        try:
            alerts.extend(rule(**kwargs))
        except (KeyError, TypeError, ValueError) as exc:
            # Une règle mal configurée ne doit pas empêcher les autres
            # de s'exécuter : on la signale et on continue.
            logger.error("Règle %s en échec : %s", name, exc)

    # sorted() est stable : à gravité égale, l'ordre des règles est gardé.
    return sorted(
        alerts,
        key=lambda alert: SEVERITY_RANK.get(alert.severity, 0),
        reverse=True,
    )
