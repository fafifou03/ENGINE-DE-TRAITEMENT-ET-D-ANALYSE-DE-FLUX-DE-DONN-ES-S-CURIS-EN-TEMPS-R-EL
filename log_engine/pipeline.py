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
