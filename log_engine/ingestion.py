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
from datetime import datetime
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
