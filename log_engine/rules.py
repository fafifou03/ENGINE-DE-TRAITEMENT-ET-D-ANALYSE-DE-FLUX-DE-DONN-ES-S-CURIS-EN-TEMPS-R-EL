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


# ----------------------------------------------------------------------
# Règles disponibles
# ----------------------------------------------------------------------
def rule_brute_force(
    *,
    stats: Aggregates,
    threshold: int = DEFAULT_BRUTE_FORCE_THRESHOLD,
    window: int = DEFAULT_BRUTE_FORCE_WINDOW,
    **_: Any,
) -> list[Alert]:
    """Signale les séries d'échecs de connexion consécutifs."""
    attacks, _cleared = detect_brute_force(
        stats.auth_events, threshold, window
    )
    alerts = []
    for attack in attacks:
        message = (
            f"{attack.failures} échecs de connexion consécutifs entre "
            f"{attack.start:%H:%M:%S} et {attack.end:%H:%M:%S} "
            f"(comptes visés : {', '.join(attack.users)})"
        )
        if attack.compromised:
            message += " puis CONNEXION RÉUSSIE : compte compromis"
        severity = "CRITICAL" if attack.compromised else "ERROR"
        alerts.append(Alert("force_brute", severity, attack.ip, message))
    return alerts


def rule_blacklisted_ips(
    *,
    stats: Aggregates,
    blacklist: frozenset[str] = frozenset(),
    **_: Any,
) -> list[Alert]:
    """Signale les adresses de la liste noire vues dans les logs."""
    return [
        Alert(
            "liste_noire",
            "ERROR",
            ip,
            "adresse de la liste noire active "
            f"({stats.errors_by_ip.get(ip, 0)} erreur(s) générée(s))",
        )
        for ip in sorted(stats.active_ips & blacklist)
    ]


def rule_error_burst(
    *,
    stats: Aggregates,
    max_errors: int = DEFAULT_MAX_ERRORS_PER_IP,
    **_: Any,
) -> list[Alert]:
    """Signale les adresses qui génèrent un nombre anormal d'erreurs."""
    return [
        Alert(
            "rafale_erreurs",
            "WARNING",
            ip,
            f"{count} erreurs générées (seuil : {max_errors})",
        )
        for ip, count in sorted(stats.errors_by_ip.items())
        if count > max_errors
    ]


def rule_sensitive_ports(
    *,
    stats: Aggregates,
    sensitive_ports: frozenset[int] = SENSITIVE_PORTS,
    **_: Any,
) -> list[Alert]:
    """Signale les connexions vers des ports d'administration."""
    alerts = []
    for source, targets in sorted(stats.outbound_targets.items()):
        hits = sorted(
            target for target in targets if target[1] in sensitive_ports
        )
        if not hits:
            continue
        listing = ", ".join(
            f"{ip}:{port}/{protocol}" for ip, port, protocol in hits
        )
        alerts.append(
            Alert(
                "ports_sensibles",
                "WARNING",
                source,
                f"connexion vers un port d'administration : {listing}",
            )
        )
    return alerts


def rule_rejected_lines(
    *,
    counters: Mapping[str, int] | None = None,
    max_rejected_ratio: float = DEFAULT_MAX_REJECTED_RATIO,
    **_: Any,
) -> list[Alert]:
    """Signale un flux dont trop de lignes sont inexploitables.

    Un journal soudain rempli de lignes illisibles peut être le signe
    d'une corruption ou d'une tentative de masquer des traces.
    """
    if not counters:
        return []
    read = counters.get("lignes_lues", 0)
    rejected = read - counters.get("enregistrements_valides", 0)
    if not read or rejected / read <= max_rejected_ratio:
        return []
    return [
        Alert(
            "lignes_rejetees",
            "WARNING",
            "flux",
            f"{rejected / read:.0%} des lignes rejetées "
            f"(seuil : {max_rejected_ratio:.0%})",
        )
    ]


# Registre des règles : le nom (utilisé en ligne de commande) pointe
# directement sur l'objet fonction.
AVAILABLE_RULES: dict[str, SecurityRule] = {
    "force_brute": rule_brute_force,
    "liste_noire": rule_blacklisted_ips,
    "rafale_erreurs": rule_error_burst,
    "ports_sensibles": rule_sensitive_ports,
    "lignes_rejetees": rule_rejected_lines,
}
