"""Module 1 - Ingestion des données et générateurs mémoire.

Deux idées guident ce module :

1. on ne charge **jamais** un fichier entier en RAM : la lecture se fait
   avec des générateurs (``yield`` / ``yield from``), une ligne à la
   fois, uniquement quand le reste du pipeline la demande ;
2. chaque ligne devient un **dictionnaire** dont les métadonnées fixes
   (IP, port, protocole) sont rangées dans un **tuple** immuable.

Format d'une ligne ::

    horodatage | niveau | ip:port/protocole | utilisateur | payload

Le payload est soit un objet JSON, soit un tableau JSON décrivant une
connexion (``["10.0.0.8", 22, "TCP"]``), soit une chaîne brute.
"""

import json
import logging
from collections.abc import Iterable, Iterator
from datetime import datetime, timezone
from pathlib import Path

from log_engine.config import (
    CATEGORY_UNKNOWN,
    FIELD_COUNT,
    FIELD_SEPARATOR,
    MAX_LINE_LENGTH,
)
from log_engine.exceptions import LogParseError, LogSourceError
from log_engine.models import Connection, LogRecord, Payload

logger = logging.getLogger(__name__)


# ----------------------------------------------------------------------
# Générateurs de lecture
# ----------------------------------------------------------------------
def read_log_file(path: str | Path, encoding: str = "utf-8") -> Iterator[str]:
    """Lit un fichier de logs ligne par ligne, à la demande.

    C'est un générateur : rien n'est lu tant qu'on n'itère pas dessus,
    et une seule ligne est présente en mémoire à un instant donné.

    Raises:
        LogSourceError: si le fichier est introuvable ou illisible
            (levée à la première itération, pas à l'appel).
    """
    file_path = Path(path)
    try:
        # errors="replace" : un octet invalide ne doit pas faire planter
        # tout le traitement, il est remplacé par le caractère U+FFFD.
        handle = file_path.open("r", encoding=encoding, errors="replace")
    except OSError as exc:
        raise LogSourceError(
            f"Impossible d'ouvrir la source {file_path} : {exc.strerror}"
        ) from exc

    with handle:
        for line in handle:
            yield line.rstrip("\r\n")


def read_log_sources(paths: Iterable[str | Path]) -> Iterator[str]:
    """Enchaîne la lecture de plusieurs fichiers de logs successifs.

    Le travail est délégué au sous-générateur ``read_log_file`` grâce à
    ``yield from`` : du point de vue de l'appelant, il n'y a qu'un seul
    flux continu de lignes. Une source illisible est signalée puis
    ignorée pour ne pas interrompre l'analyse des autres.
    """
    for path in paths:
        try:
            yield from read_log_file(path)
        except LogSourceError as exc:
            logger.warning("Source ignorée - %s", exc)
            continue


# ----------------------------------------------------------------------
# Parsing d'une ligne
# ----------------------------------------------------------------------
def parse_connection(field: str) -> Connection:
    """Transforme ``"192.168.1.17:52344/TCP"`` en tuple immuable.

    >>> parse_connection("192.168.1.17:52344/TCP")
    ('192.168.1.17', 52344, 'TCP')
    """
    address, _, protocol = field.partition("/")
    ip, _, port = address.rpartition(":")
    ip, port, protocol = ip.strip(" []"), port.strip(), protocol.strip()
    if not ip or not port.isdigit() or not protocol:
        raise LogParseError(f"connexion invalide : {field!r}")
    return (ip, int(port), protocol)


def parse_payload(raw: str) -> Payload:
    """Décode le payload : objet JSON, tuple de connexion ou texte brut.

    On utilise ``json.loads`` (et surtout pas ``eval``) : le contenu
    d'un log n'est pas une donnée de confiance.
    """
    text = raw.strip()
    if not text.startswith(("{", "[")):
        return text

    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        # JSON tronqué ou corrompu : on garde l'information en brut.
        return text

    match data:
        case dict():
            return data
        case [str() as ip, int() as port, str() as protocol]:
            return (ip, port, protocol)
        case _:
            return text


def parse_line(line: str) -> LogRecord:
    """Parse une ligne de log et la structure sous forme de dictionnaire.

    Raises:
        LogParseError: si la ligne ne respecte pas le format attendu.
    """
    if len(line) > MAX_LINE_LENGTH:
        raise LogParseError(f"ligne trop longue ({len(line)} caractères)")

    # maxsplit : le payload peut lui-même contenir le séparateur.
    fields = [
        field.strip()
        for field in line.split(FIELD_SEPARATOR, FIELD_COUNT - 1)
    ]
    if len(fields) != FIELD_COUNT:
        raise LogParseError(
            f"{len(fields)} champ(s) trouvé(s), {FIELD_COUNT} attendus"
        )
    raw_timestamp, level, raw_connection, user, raw_payload = fields

    try:
        # Les dates sans fuseau représentent des heures UTC.
        if raw_timestamp.endswith("Z"):
            raw_timestamp = raw_timestamp[:-1] + "+00:00"
        timestamp = datetime.fromisoformat(raw_timestamp)
        if timestamp.tzinfo is not None:
            timestamp = timestamp.astimezone(timezone.utc).replace(tzinfo=None)
    except (ValueError, OverflowError) as exc:
        raise LogParseError(
            f"horodatage invalide : {raw_timestamp!r}"
        ) from exc

    connection = parse_connection(raw_connection)
    return {
        "timestamp": timestamp,
        "level": level,
        "ip": connection[0],
        "connection": connection,
        "user": user,
        "payload": parse_payload(raw_payload),
        "category": CATEGORY_UNKNOWN,
    }


def safe_parse(line: str) -> LogRecord | None:
    """Variante tolérante de ``parse_line``.

    Renvoie ``None`` pour une ligne illisible au lieu de lever une
    exception : le pipeline élimine ensuite ces ``None`` avec
    ``filter(None, ...)`` sans jamais s'interrompre.
    """
    try:
        return parse_line(line)
    except LogParseError as exc:
        logger.debug("Ligne rejetée (%s) : %.60s", exc, line)
        return None
