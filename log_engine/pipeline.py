"""Module 2 - Pipeline de transformation et programmation fonctionnelle.

Le pipeline est une **chaîne d'itérateurs paresseux** : chaque étape
(``filter``, ``map`` ou générateur) ne traite un élément que lorsque
l'étape suivante le lui demande. Assembler le pipeline ne lit donc
aucune ligne ; c'est sa consommation (module d'agrégation) qui tire
les données une par une à travers toutes les étapes.

    lignes -> nettoyage -> parsing -> normalisation -> validation -> routage
"""

import ipaddress
from collections import defaultdict
from collections.abc import Iterable, Iterator
from functools import lru_cache
from typing import TypeVar

from log_engine.config import (
    CATEGORY_AUTH_FAILURE,
    CATEGORY_AUTH_SUCCESS,
    CATEGORY_CLIENT_ERROR,
    CATEGORY_CONNECTION,
    CATEGORY_EMPTY,
    CATEGORY_EVENT,
    CATEGORY_MESSAGE,
    CATEGORY_REQUEST,
    CATEGORY_SENSITIVE_CONNECTION,
    CATEGORY_SERVER_ERROR,
    CATEGORY_SYSTEM_ERROR,
    CATEGORY_UNKNOWN,
    COMMENT_PREFIX,
    LEVEL_ALIASES,
    MAX_PORT,
    SENSITIVE_PORTS,
    SEVERITY_RANK,
)
from log_engine.ingestion import safe_parse
from log_engine.models import LogRecord, Payload, RecordPredicate

T = TypeVar("T")

ANONYMOUS_USER = "anonyme"


# ----------------------------------------------------------------------
# Outils
# ----------------------------------------------------------------------
def count_stage(
    items: Iterable[T], counters: defaultdict[str, int], name: str
) -> Iterator[T]:
    """Compte les éléments qui traversent une étape, sans les stocker.

    Le générateur laisse passer chaque élément tel quel ; il sert de
    "compteur de passage" entre deux étapes du pipeline. Les compteurs
    ne sont donc à jour qu'une fois le flux entièrement consommé.
    """
    for item in items:
        counters[name] += 1
        yield item


@lru_cache(maxsize=4096)
def is_valid_ip(value: str) -> bool:
    """Indique si ``value`` est une adresse IPv4 ou IPv6 bien formée.

    Les mêmes adresses reviennent sans cesse dans un log : le cache
    (borné) évite de refaire la validation à chaque ligne.
    """
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


# ----------------------------------------------------------------------
# Normalisation (utilisée avec map)
# ----------------------------------------------------------------------
def normalize_record(record: LogRecord) -> LogRecord:
    """Nettoie et uniformise un enregistrement.

    * niveau : espaces retirés, majuscules, alias (``warn`` -> WARNING) ;
    * utilisateur : espaces retirés, minuscules, ``-`` -> anonyme ;
    * protocole : majuscules ;
    * payload : clés JSON en minuscules, espaces multiples réduits.

    La fonction renvoie un **nouveau** dictionnaire : l'enregistrement
    reçu n'est pas modifié (pas d'effet de bord).
    """
    level = record["level"].strip().upper()
    level = LEVEL_ALIASES.get(level, level)

    user = record["user"].strip().lower()
    if user in ("", "-"):
        user = ANONYMOUS_USER

    ip, port, protocol = record["connection"]

    payload: Payload = record["payload"]
    if isinstance(payload, str):
        payload = " ".join(payload.split())
    elif isinstance(payload, dict):
        payload = {str(key).lower(): value for key, value in payload.items()}

    return {
        "timestamp": record["timestamp"],
        "level": level,
        "ip": ip,
        "connection": (ip, port, protocol.upper()),
        "user": user,
        "payload": payload,
        "category": record["category"],
    }


def format_record(record: LogRecord) -> str:
    """Reformate un enregistrement en une ligne alignée (f-string)."""
    ip, port, protocol = record["connection"]
    return (
        f"{record['timestamp']:%Y-%m-%d %H:%M:%S} "
        f"[{record['level']:<8}] "
        f"{record['user']:<10} "
        f"{ip:>15}:{port:<5} {protocol:<4} "
        f"-> {record['category']}"
    )


# ----------------------------------------------------------------------
# Routage par format (Structural Pattern Matching)
# ----------------------------------------------------------------------
def route_log(entry: object) -> str:
    """Route une entrée de log selon son format et renvoie sa catégorie.

    Trois formats sont reconnus, sans cascade de ``if / elif / else`` :

    * une **chaîne brute** : ``"Connection established"`` ;
    * un **dictionnaire** : ``{"level": "ERROR", "code": 500}`` ;
    * un **tuple de connexion** : ``("10.0.0.8", 22, "TCP")``.

    Un enregistrement complet est lui-même un dictionnaire dont le
    payload a l'un de ces trois formats : la fonction se rappelle alors
    sur le payload, ce qui évite de dupliquer les cas.
    """
    match entry:
        # -- Format 1 : chaîne brute ------------------------------------
        case str() as text if not text.strip():
            return CATEGORY_EMPTY
        case str():
            return CATEGORY_MESSAGE

        # -- Format 2 : tuple de connexion (IP, port, protocole) --------
        case (str(), int() as port, str()) if port in SENSITIVE_PORTS:
            return CATEGORY_SENSITIVE_CONNECTION
        case (str(), int(), str()):
            return CATEGORY_CONNECTION

        # -- Enregistrement complet : on route d'après son payload ------
        case {"level": level, "payload": dict() as payload}:
            # Le payload JSON est "aplati" à côté du niveau pour être
            # routé comme un dictionnaire d'événement classique.
            return route_log({**payload, "level": level})
        case {"level": "ERROR" | "CRITICAL", "payload": str()}:
            # Message texte d'un niveau grave : panne système.
            return CATEGORY_SYSTEM_ERROR
        case {"payload": str() | tuple() as payload}:
            return route_log(payload)

        # -- Format 3 : dictionnaire d'événement ------------------------
        case {"event": "login_failed"}:
            return CATEGORY_AUTH_FAILURE
        case {"event": "login_success"}:
            return CATEGORY_AUTH_SUCCESS
        case {"level": "ERROR" | "CRITICAL", "code": int() as code}:
            if code >= 500:
                return CATEGORY_SERVER_ERROR
            return CATEGORY_CLIENT_ERROR
        case {"code": int()}:
            return CATEGORY_REQUEST
        case {"level": "ERROR" | "CRITICAL"}:
            return CATEGORY_SYSTEM_ERROR
        case {"level": str()}:
            return CATEGORY_EVENT

        # -- Tout le reste ----------------------------------------------
        case _:
            return CATEGORY_UNKNOWN


def categorize(record: LogRecord) -> LogRecord:
    """Renvoie une copie de l'enregistrement avec sa catégorie."""
    routed = record.copy()
    routed["category"] = route_log(record)
    return routed


# ----------------------------------------------------------------------
# Assemblage du pipeline
# ----------------------------------------------------------------------
def build_pipeline(
    lines: Iterable[str],
    counters: defaultdict[str, int] | None = None,
    extra_filters: Iterable[RecordPredicate] = (),
) -> Iterator[LogRecord]:
    """Assemble la chaîne de transformations (sans rien exécuter).

    Args:
        lines: flux de lignes brutes (fichier, plusieurs fichiers ou
            flux simulé) ; n'importe quel itérable convient.
        counters: compteurs de passage mis à jour pendant le traitement.
        extra_filters: prédicats supplémentaires fournis par l'appelant
            (des fonctions passées en argument).

    Returns:
        Un itérateur paresseux d'enregistrements normalisés et routés.
    """
    if counters is None:
        counters = defaultdict(int)

    # 1. Nettoyage du texte : espaces, lignes vides, commentaires.
    raw_lines = count_stage(lines, counters, "lignes_lues")
    stripped = map(str.strip, raw_lines)
    non_empty = filter(None, stripped)
    useful: Iterator[str] = filter(
        lambda line: not line.startswith(COMMENT_PREFIX), non_empty
    )
    useful = count_stage(useful, counters, "lignes_utiles")

    # 2. Parsing : safe_parse renvoie None pour une ligne illisible,
    #    et filter(None, ...) retire ces None du flux.
    parsed: Iterator[LogRecord] = filter(None, map(safe_parse, useful))
    parsed = count_stage(parsed, counters, "lignes_parsees")

    # 3. Normalisation de chaque enregistrement.
    normalized = map(normalize_record, parsed)

    # 4. Validation : on exclut les requêtes invalides.
    valid: Iterator[LogRecord] = filter(
        lambda record: record["level"] in SEVERITY_RANK, normalized
    )
    valid = filter(lambda record: is_valid_ip(record["ip"]), valid)
    valid = filter(
        lambda record: 0 < record["connection"][1] <= MAX_PORT, valid
    )
    valid = count_stage(valid, counters, "enregistrements_valides")

    # 5. Filtres optionnels de l'appelant (ex. adresses à ignorer).
    for predicate in extra_filters:
        valid = filter(predicate, valid)
    retained = count_stage(valid, counters, "enregistrements_retenus")

    # 6. Routage : chaque enregistrement reçoit sa catégorie.
    return map(categorize, retained)
