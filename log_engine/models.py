"""Structures de données partagées par tous les modules.

* un enregistrement de log est un **dictionnaire** (``LogRecord``) ;
* les métadonnées fixes sont des **tuples** immuables (``Connection``,
  ``AuthEvent``, ``Alert``...).

Les ``TypedDict`` / ``NamedTuple`` restent de vrais ``dict`` / ``tuple``
à l'exécution : ils apportent seulement le typage et des noms de champs.
"""

from collections.abc import Callable
from datetime import datetime
from typing import Any, NamedTuple, TypeAlias, TypedDict

# Métadonnées réseau d'une ligne : (adresse IP, port, protocole).
Connection: TypeAlias = tuple[str, int, str]

# Charge utile d'une ligne : objet JSON, tuple de connexion ou texte brut.
Payload: TypeAlias = dict[str, Any] | Connection | str


class LogRecord(TypedDict):
    """Une ligne de log une fois parsée."""

    timestamp: datetime
    level: str
    ip: str
    connection: Connection
    user: str
    payload: Payload
    category: str


class AuthEvent(NamedTuple):
    """Tentative de connexion vue depuis une adresse IP."""

    timestamp: datetime
    success: bool
    user: str


class BruteForceAttack(NamedTuple):
    """Série d'échecs de connexion consécutifs détectée pour une IP."""

    ip: str
    failures: int
    users: tuple[str, ...]
    start: datetime
    end: datetime
    compromised: bool


class Alert(NamedTuple):
    """Alerte remontée par une règle de sécurité."""

    rule: str
    severity: str
    target: str
    message: str


# Une règle de sécurité est une fonction : elle reçoit la configuration
# par mots-clés et renvoie la liste des alertes qu'elle a trouvées.
SecurityRule: TypeAlias = Callable[..., list[Alert]]

# Prédicat utilisable avec filter() sur des enregistrements.
RecordPredicate: TypeAlias = Callable[[LogRecord], bool]
