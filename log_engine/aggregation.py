"""Module 3 - Agrégation et traitement de données avancé.

C'est ici que le flux paresseux est enfin **consommé**, en une seule
passe. On ne conserve que des agrégats (compteurs, ensembles d'IP,
historique d'authentification borné) : la mémoire utilisée dépend du
nombre d'utilisateurs et d'adresses distinctes, pas du nombre de lignes.
"""

import logging
from collections import defaultdict, deque
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from log_engine.config import (
    AUTH_HISTORY_LIMIT,
    CATEGORY_AUTH_FAILURE,
    CATEGORY_AUTH_SUCCESS,
    COMMENT_PREFIX,
    DEFAULT_BLACKLIST,
    DEFAULT_BRUTE_FORCE_THRESHOLD,
    DEFAULT_BRUTE_FORCE_WINDOW,
    ERROR_LEVELS,
)
from log_engine.exceptions import LogSourceError
from log_engine.ingestion import read_log_file
from log_engine.models import (
    AuthEvent,
    BruteForceAttack,
    Connection,
    LogRecord,
)
from log_engine.pipeline import is_valid_ip

logger = logging.getLogger(__name__)


# ----------------------------------------------------------------------
# Accumulation dynamique (defaultdict)
# ----------------------------------------------------------------------
def _counter() -> defaultdict[str, int]:
    """Compteur : une clé absente vaut 0, donc jamais de KeyError."""
    return defaultdict(int)


def _nested_counter() -> defaultdict[str, defaultdict[str, int]]:
    """Compteur à deux niveaux, ex. ``compteur[utilisateur][niveau]``."""
    return defaultdict(_counter)


def _auth_history() -> defaultdict[str, deque[AuthEvent]]:
    """Historique d'authentification par IP, borné par ``maxlen``."""
    return defaultdict(lambda: deque(maxlen=AUTH_HISTORY_LIMIT))


@dataclass
class Aggregates:
    """Résultat de la passe d'agrégation sur le flux d'enregistrements."""

    total: int = 0
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    # Compteurs
    by_level: defaultdict[str, int] = field(default_factory=_counter)
    by_category: defaultdict[str, int] = field(default_factory=_counter)
    by_user: defaultdict[str, int] = field(default_factory=_counter)
    errors_by_ip: defaultdict[str, int] = field(default_factory=_counter)
    levels_by_user: defaultdict[str, defaultdict[str, int]] = field(
        default_factory=_nested_counter
    )
    timeline: defaultdict[str, defaultdict[str, int]] = field(
        default_factory=_nested_counter
    )
    # Ensembles d'adresses IP uniques
    active_ips: set[str] = field(default_factory=set)
    error_ips: set[str] = field(default_factory=set)
    # Matière première des règles de sécurité
    auth_events: defaultdict[str, deque[AuthEvent]] = field(
        default_factory=_auth_history
    )
    outbound_targets: defaultdict[str, set[Connection]] = field(
        default_factory=lambda: defaultdict(set)
    )


def time_bucket(timestamp: datetime) -> str:
    """Tranche de 10 minutes à laquelle appartient un horodatage.

    >>> time_bucket(datetime(2026, 11, 2, 8, 47, 12))
    '2026-11-02 08:40'
    """
    return f"{timestamp:%Y-%m-%d %H}:{timestamp.minute // 10 * 10:02d}"


def aggregate(records: Iterable[LogRecord]) -> Aggregates:
    """Consomme le flux d'enregistrements et calcule tous les agrégats.

    Chaque enregistrement est lu une seule fois puis oublié : c'est
    cette boucle qui "tire" les lignes à travers tout le pipeline.
    """
    stats = Aggregates()
    for record in records:
        timestamp = record["timestamp"]
        level, ip, user = record["level"], record["ip"], record["user"]
        category = record["category"]

        stats.total += 1
        if stats.first_seen is None or timestamp < stats.first_seen:
            stats.first_seen = timestamp
        if stats.last_seen is None or timestamp > stats.last_seen:
            stats.last_seen = timestamp

        # defaultdict : on incrémente sans tester l'existence de la clé.
        stats.by_level[level] += 1
        stats.by_category[category] += 1
        stats.by_user[user] += 1
        stats.levels_by_user[user][level] += 1
        stats.timeline[time_bucket(timestamp)][level] += 1

        # set : une IP déjà vue n'est pas ajoutée une seconde fois.
        stats.active_ips.add(ip)
        if level in ERROR_LEVELS:
            stats.error_ips.add(ip)
            stats.errors_by_ip[ip] += 1

        if category in (CATEGORY_AUTH_FAILURE, CATEGORY_AUTH_SUCCESS):
            success = category == CATEGORY_AUTH_SUCCESS
            stats.auth_events[ip].append(AuthEvent(timestamp, success, user))

        payload = record["payload"]
        if isinstance(payload, tuple):
            # Un tuple est hachable : il peut être rangé dans un set.
            stats.outbound_targets[ip].add(payload)

    return stats


# ----------------------------------------------------------------------
# Ensembles et unicités (set / frozenset)
# ----------------------------------------------------------------------
def load_blacklist(path: str | Path | None = None) -> frozenset[str]:
    """Charge la liste noire d'IP sous forme de ``frozenset`` immuable.

    Le fichier contient une adresse par ligne ; les lignes vides, les
    commentaires et les adresses mal formées sont ignorés. Sans fichier
    exploitable, on retombe sur la liste par défaut.
    """
    if path is None:
        return DEFAULT_BLACKLIST

    try:
        lines = map(str.strip, read_log_file(path))
        entries = filter(
            lambda line: line and not line.startswith(COMMENT_PREFIX),
            lines,
        )
        return frozenset(filter(is_valid_ip, entries))
    except LogSourceError as exc:
        logger.warning("Liste noire par défaut utilisée - %s", exc)
        return DEFAULT_BLACKLIST


def compare_with_blacklist(
    active_ips: set[str],
    error_ips: set[str],
    blacklist: frozenset[str],
) -> dict[str, frozenset[str]]:
    """Croise les IP observées avec la liste noire.

    Les quatre opérations ensemblistes sont utilisées :

    * ``|`` union : tout ce qu'il faut surveiller ;
    * ``&`` intersection : IP blacklistées réellement actives ;
    * ``-`` différence : IP blacklistées jamais vues, et IP en erreur
      absentes de la liste noire (candidates à l'ajout) ;
    * ``^`` différence symétrique : IP actives ou blacklistées,
      présentes dans un seul des deux ensembles. La comparaison entre
      IP en erreur et liste noire est également fournie.
    """
    return {
        "surveillance": frozenset(active_ips | blacklist),
        "blacklistees_actives": frozenset(active_ips & blacklist),
        "blacklistees_inactives": blacklist - active_ips,
        "erreurs_hors_blacklist": frozenset(error_ips - blacklist),
        "actives_ou_blacklistees": frozenset(active_ips ^ blacklist),
        "divergences": frozenset(error_ips ^ blacklist),
    }


# ----------------------------------------------------------------------
# Détection d'attaques par force brute (while / for / break / else)
# ----------------------------------------------------------------------
def _build_attack(
    ip: str, events: Sequence[AuthEvent], start: int, threshold: int
) -> BruteForceAttack:
    """Décrit l'attaque dont la série d'échecs commence à ``start``."""
    # On prolonge la série au-delà du seuil tant que les échecs durent.
    end = start + threshold
    while end < len(events) and not events[end].success:
        end += 1

    streak = events[start:end]
    users = {event.user for event in streak}
    return BruteForceAttack(
        ip=ip,
        failures=len(streak),
        users=tuple(sorted(users)),
        start=streak[0].timestamp,
        end=streak[-1].timestamp,
        # La réussite doit concerner un compte visé par cette série.
        compromised=end < len(events) and events[end].user in users,
    )


def detect_brute_force(
    auth_events: Mapping[str, Iterable[AuthEvent]],
    threshold: int = DEFAULT_BRUTE_FORCE_THRESHOLD,
    window: int = DEFAULT_BRUTE_FORCE_WINDOW,
) -> tuple[list[BruteForceAttack], list[str]]:
    """Détecte ``threshold`` échecs de connexion consécutifs par IP.

    Les échecs doivent en plus tenir dans ``window`` secondes, pour ne
    pas confondre une attaque avec un utilisateur qui se trompe de mot
    de passe de temps en temps.

    Returns:
        ``(attaques, ip_saines)`` : les attaques détectées et les IP
        dont le cycle de détection s'est terminé sans rien trouver.

    Raises:
        ValueError: si ``threshold`` ou ``window`` n'est pas positif.
    """
    if threshold < 1 or window < 1:
        raise ValueError("threshold et window doivent être >= 1")

    attacks: list[BruteForceAttack] = []
    cleared: list[str] = []

    for ip, history in auth_events.items():
        # Les fichiers sont lus l'un après l'autre : on remet les
        # tentatives de cette IP dans l'ordre chronologique.
        events = sorted(history)

        if len(events) < threshold:
            # Trop peu de tentatives pour atteindre le seuil : inutile
            # d'analyser cette IP, on passe directement à la suivante.
            cleared.append(ip)
            continue

        start = 0
        while start + threshold <= len(events):
            candidates = events[start:start + threshold]

            for offset, event in enumerate(candidates):
                if event.success:
                    # Une réussite casse la série : la prochaine fenêtre
                    # commencera juste après elle.
                    start += offset + 1
                    break
            else:
                # Pas de break : les `threshold` tentatives de la
                # fenêtre sont toutes des échecs.
                first, last = candidates[0], candidates[-1]
                elapsed = (last.timestamp - first.timestamp).total_seconds()
                if elapsed > window:
                    # Échecs trop espacés dans le temps : on décale la
                    # fenêtre d'un cran et on reprend le while.
                    start += 1
                    continue

                attacks.append(_build_attack(ip, events, start, threshold))
                # Attaque confirmée : on arrête l'analyse de cette IP.
                break
        else:
            # Pas de break : toutes les fenêtres ont été examinées sans
            # trouver d'attaque. Le cycle de détection est complet et
            # l'IP est validée comme saine.
            cleared.append(ip)

    return attacks, cleared
