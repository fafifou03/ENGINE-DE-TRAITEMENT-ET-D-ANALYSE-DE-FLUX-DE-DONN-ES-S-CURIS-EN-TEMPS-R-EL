"""Constantes et paramètres par défaut du moteur.

Tout ce qui est "réglable" est regroupé ici pour éviter les valeurs
magiques dispersées dans le code. Les collections de référence sont
volontairement immuables (tuple / frozenset).
"""

from pathlib import Path
from typing import Final

# --- Arborescence -------------------------------------------------------
PROJECT_ROOT: Final[Path] = Path(__file__).resolve().parent.parent
DATA_DIR: Final[Path] = PROJECT_ROOT / "data"
REPORT_DIR: Final[Path] = PROJECT_ROOT / "reports"
DEFAULT_BLACKLIST_FILE: Final[Path] = DATA_DIR / "blacklist.txt"

# --- Format d'une ligne -------------------------------------------------
# horodatage | niveau | ip:port/protocole | utilisateur | payload
FIELD_SEPARATOR: Final[str] = "|"
FIELD_COUNT: Final[int] = 5
COMMENT_PREFIX: Final[str] = "#"
# Une ligne anormalement longue est rejetée (protection mémoire).
MAX_LINE_LENGTH: Final[int] = 4096
MAX_PORT: Final[int] = 65535

# --- Niveaux de sévérité ------------------------------------------------
# Du moins grave au plus grave : l'ordre du tuple sert de classement.
SEVERITY_LEVELS: Final[tuple[str, ...]] = (
    "INFO",
    "WARNING",
    "ERROR",
    "CRITICAL",
)
SEVERITY_RANK: Final[dict[str, int]] = {
    level: rank for rank, level in enumerate(SEVERITY_LEVELS)
}
ERROR_LEVELS: Final[frozenset[str]] = frozenset({"ERROR", "CRITICAL"})
# Variantes rencontrées dans les logs, ramenées au niveau standard.
LEVEL_ALIASES: Final[dict[str, str]] = {
    "WARN": "WARNING",
    "ERR": "ERROR",
    "CRIT": "CRITICAL",
    "FATAL": "CRITICAL",
}

# --- Catégories attribuées par le routage (match-case) ------------------
CATEGORY_AUTH_FAILURE: Final[str] = "auth_echec"
CATEGORY_AUTH_SUCCESS: Final[str] = "auth_succes"
CATEGORY_SERVER_ERROR: Final[str] = "erreur_serveur"
CATEGORY_CLIENT_ERROR: Final[str] = "erreur_client"
CATEGORY_REQUEST: Final[str] = "requete"
CATEGORY_CONNECTION: Final[str] = "connexion"
CATEGORY_SENSITIVE_CONNECTION: Final[str] = "connexion_sensible"
CATEGORY_MESSAGE: Final[str] = "message"
CATEGORY_EMPTY: Final[str] = "vide"
CATEGORY_SYSTEM_ERROR: Final[str] = "erreur_systeme"
CATEGORY_EVENT: Final[str] = "evenement"
CATEGORY_UNKNOWN: Final[str] = "inconnu"

# --- Sécurité -----------------------------------------------------------
# Ports d'administration : SSH, Telnet, SMB, RDP.
SENSITIVE_PORTS: Final[frozenset[int]] = frozenset({22, 23, 445, 3389})
# X échecs de connexion consécutifs...
DEFAULT_BRUTE_FORCE_THRESHOLD: Final[int] = 5
# ... en moins de N secondes.
DEFAULT_BRUTE_FORCE_WINDOW: Final[int] = 120
DEFAULT_MAX_ERRORS_PER_IP: Final[int] = 20
# Part de lignes inexploitables au-delà de laquelle le flux est suspect.
DEFAULT_MAX_REJECTED_RATIO: Final[float] = 0.2
# Historique d'authentification conservé par IP (borne la mémoire).
AUTH_HISTORY_LIMIT: Final[int] = 10_000

# Liste noire de secours si aucun fichier n'est fourni. Les adresses
# viennent des plages réservées à la documentation (RFC 5737) : aucune
# machine réelle n'est visée.
DEFAULT_BLACKLIST: Final[frozenset[str]] = frozenset(
    {
        "203.0.113.45",
        "203.0.113.99",
        "192.0.2.66",
        "192.0.2.150",
        "198.51.100.200",
    }
)
