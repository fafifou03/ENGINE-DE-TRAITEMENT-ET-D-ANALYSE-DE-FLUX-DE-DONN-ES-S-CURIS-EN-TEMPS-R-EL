"""Simulateur de flux de logs : jeu de données de test reproductible.

Le simulateur est lui aussi un générateur : il fabrique les lignes une
par une, ce qui permet soit de les écrire dans un fichier, soit de les
injecter directement dans le pipeline (``main.py --simulate N``) sans
jamais stocker le flux.

Le trafic "normal" est tiré au hasard (graine fixée, donc résultat
reproductible) et des scénarios d'attaque connus à l'avance y sont
glissés, pour pouvoir vérifier ce que le moteur doit détecter. Des
lignes abîmées (vides, illisibles, invalides, mal formatées) sont
ajoutées volontairement pour exercer le filtrage et la normalisation.

Utilisation ::

    python -m log_engine.simulator                  # régénère data/
    python -m log_engine.simulator -o gros.log -n 500000

Toutes les adresses "externes" viennent des plages réservées à la
documentation (RFC 5737) : elles ne désignent aucune machine réelle.
"""

import argparse
import json
import random
import sys
from collections import defaultdict, deque
from collections.abc import Callable, Iterable, Iterator, Sequence
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, NamedTuple

from log_engine.config import DATA_DIR

DEFAULT_START = datetime(2026, 11, 2, 8, 0, 0)
DEFAULT_LINES = 3000
NOISE_RATE = 0.04  # lignes inexploitables
MESSY_RATE = 0.06  # lignes valides mais mal formatées
TIMESTAMP_LENGTH = len(DEFAULT_START.isoformat(timespec="seconds"))


class SimEvent(NamedTuple):
    """Un événement simulé, avant sa mise en forme en ligne de log."""

    level: str
    ip: str
    port: int
    protocol: str
    user: str
    payload: dict[str, Any] | list[Any] | str
    delay: int = 0  # secondes d'attente supplémentaires avant l'événement


ScenarioBuilder = Callable[[random.Random], list[SimEvent]]

# ----------------------------------------------------------------------
# Décor : postes de travail, serveurs, messages
# ----------------------------------------------------------------------
_USER_NAMES = (
    "alice", "bob", "chloe", "david", "emma", "farid", "gaelle", "hugo",
    "ines", "jules", "karim", "lea", "marc", "nadia", "oscar", "paul",
    "quentin", "rose", "sami", "tina", "ugo", "vera", "william", "yanis",
)
# (utilisateur, adresse IP de son poste)
WORKSTATIONS: tuple[tuple[str, str], ...] = tuple(
    (name, f"192.168.1.{10 + index}")
    for index, name in enumerate(_USER_NAMES)
)
SERVERS: tuple[tuple[str, str], ...] = (
    ("svc-web", "10.0.0.5"),
    ("svc-db", "10.0.0.6"),
    ("svc-backup", "10.0.0.7"),
)
INTERNAL_TARGETS: tuple[tuple[str, int, str], ...] = (
    ("10.0.0.5", 443, "TCP"),
    ("10.0.0.6", 5432, "TCP"),
    ("10.0.0.7", 873, "TCP"),
    ("10.0.0.2", 53, "UDP"),
)
HTTP_PATHS = ("/", "/api/users", "/api/orders", "/login", "/static/app.js")
SCAN_PATHS = ("/admin", "/.env", "/wp-login.php", "/phpmyadmin", "/.git")
# (code HTTP, niveau, poids)
HTTP_STATUSES: tuple[tuple[int, str, float], ...] = (
    (200, "INFO", 84.0),
    (304, "INFO", 8.0),
    (404, "WARNING", 7.0),
    (403, "ERROR", 0.3),
    (500, "ERROR", 0.6),
    (503, "CRITICAL", 0.1),
)
# (niveau, modèle de message, poids)
SYSTEM_MESSAGES: tuple[tuple[str, str, float], ...] = (
    ("INFO", "Connection established", 30.0),
    ("INFO", "Session closed", 25.0),
    ("INFO", "Cache refreshed in {value} ms", 20.0),
    ("INFO", "Scheduled backup completed", 10.0),
    ("WARNING", "Disk usage at {value}%", 8.0),
    ("WARNING", "Slow query detected ({value} ms)", 5.0),
    ("ERROR", "Database connection lost", 1.5),
    ("CRITICAL", "Out of memory: process killed", 0.5),
)
_LEVEL_VARIANTS = {"WARNING": "warn", "ERROR": "err", "CRITICAL": "fatal"}


def _ephemeral_port(rng: random.Random) -> int:
    """Port source choisi dans la plage dynamique."""
    return rng.randint(49152, 65535)


# ----------------------------------------------------------------------
# Trafic normal
# ----------------------------------------------------------------------
def _http_request(rng: random.Random) -> SimEvent:
    user, ip = rng.choice(WORKSTATIONS)
    code, level, _ = rng.choices(
        HTTP_STATUSES, weights=[status[2] for status in HTTP_STATUSES]
    )[0]
    payload = {
        "event": "http_request",
        "method": rng.choice(("GET", "GET", "GET", "POST")),
        "path": rng.choice(HTTP_PATHS),
        "code": code,
        "duration_ms": rng.randint(3, 900),
    }
    return SimEvent(level, ip, _ephemeral_port(rng), "TCP", user, payload)


def _login(rng: random.Random) -> SimEvent:
    user, ip = rng.choice(WORKSTATIONS)
    port = _ephemeral_port(rng)
    if rng.random() < 0.93:
        method = rng.choice(("password", "sso", "ssh_key"))
        success = {"event": "login_success", "method": method}
        return SimEvent("INFO", ip, port, "TCP", user, success)
    failure = {"event": "login_failed", "code": 401, "reason": "bad_password"}
    return SimEvent("WARNING", ip, port, "TCP", user, failure)


def _system_message(rng: random.Random) -> SimEvent:
    user, ip = rng.choice(SERVERS)
    level, template, _ = rng.choices(
        SYSTEM_MESSAGES, weights=[message[2] for message in SYSTEM_MESSAGES]
    )[0]
    text = template.format(value=rng.randint(60, 99))
    return SimEvent(level, ip, _ephemeral_port(rng), "TCP", user, text)


def _outbound_connection(rng: random.Random) -> SimEvent:
    user, ip = rng.choice(WORKSTATIONS)
    target = rng.choice(INTERNAL_TARGETS)
    # Le payload est un tableau JSON : il deviendra un tuple de connexion.
    return SimEvent(
        "INFO", ip, _ephemeral_port(rng), target[2], user, list(target)
    )


# Les fabriques d'événements sont des fonctions rangées dans un tuple,
# avec leur poids : on en tire une au hasard puis on l'appelle.
_EVENT_BUILDERS: tuple[Callable[[random.Random], SimEvent], ...] = (
    _http_request,
    _login,
    _system_message,
    _outbound_connection,
)
_EVENT_WEIGHTS = (35, 22, 25, 18)


def _random_event(rng: random.Random) -> SimEvent:
    builder = rng.choices(_EVENT_BUILDERS, weights=_EVENT_WEIGHTS)[0]
    return builder(rng)


# ----------------------------------------------------------------------
# Scénarios scriptés
# ----------------------------------------------------------------------
def _failed_logins(
    rng: random.Random, ip: str, user: str, count: int, delay: int = 0
) -> list[SimEvent]:
    """``count`` échecs de connexion successifs depuis la même IP."""
    events = []
    for attempt in range(1, count + 1):
        blocked = attempt > 3
        payload = {
            "event": "login_failed",
            "code": 401,
            "reason": "too_many_attempts" if blocked else "bad_password",
            "attempt": attempt,
        }
        level = "ERROR" if blocked else "WARNING"
        events.append(
            SimEvent(
                level, ip, _ephemeral_port(rng), "TCP", user, payload, delay
            )
        )
    return events


def _scenario_brute_force(rng: random.Random) -> list[SimEvent]:
    """Force brute sur ``admin`` depuis une IP blacklistée (échoue)."""
    return _failed_logins(rng, "203.0.113.45", "admin", 8)


def _scenario_compromise(rng: random.Random) -> list[SimEvent]:
    """Force brute sur ``root`` qui réussit, puis rebond interne."""
    ip, user = "198.51.100.23", "root"
    events = _failed_logins(rng, ip, user, 6)
    success = {"event": "login_success", "method": "password"}
    events.append(
        SimEvent("INFO", ip, _ephemeral_port(rng), "TCP", user, success)
    )
    for target in (["10.0.0.6", 22, "TCP"], ["10.0.0.7", 3389, "TCP"]):
        events.append(
            SimEvent("INFO", ip, _ephemeral_port(rng), "TCP", user, target)
        )
    return events


def _scenario_scan(rng: random.Random) -> list[SimEvent]:
    """Balayage de chemins sensibles depuis une IP blacklistée."""
    events = []
    for _ in range(25):
        payload = {
            "event": "http_request",
            "method": "GET",
            "path": rng.choice(SCAN_PATHS),
            "code": 403,
            "duration_ms": rng.randint(1, 20),
        }
        events.append(
            SimEvent(
                "ERROR", "203.0.113.99", _ephemeral_port(rng), "TCP", "-",
                payload,
            )
        )
    return events


def _scenario_forgetful_user(rng: random.Random) -> list[SimEvent]:
    """Utilisateur légitime : 3 échecs puis réussite (pas une attaque)."""
    user, ip = WORKSTATIONS[7]
    events = _failed_logins(rng, ip, user, 3)
    success = {"event": "login_success", "method": "password"}
    events.append(
        SimEvent("INFO", ip, _ephemeral_port(rng), "TCP", user, success)
    )
    return events


def _scenario_slow_failures(rng: random.Random) -> list[SimEvent]:
    """Compte de service au mot de passe expiré (pas une attaque).

    Le script réessaie toutes les 90 secondes : 6 échecs consécutifs,
    donc au-dessus du seuil, mais beaucoup trop espacés pour entrer
    dans la fenêtre de temps d'une attaque par force brute.
    """
    return _failed_logins(rng, "10.0.0.9", "svc-batch", 6, delay=90)


# nom du scénario -> (position dans le flux entre 0 et 1, fabrique)
SCENARIOS: dict[str, tuple[float, ScenarioBuilder]] = {
    "force_brute": (0.25, _scenario_brute_force),
    "compromission": (0.55, _scenario_compromise),
    "scan": (0.20, _scenario_scan),
    "oubli": (0.60, _scenario_forgetful_user),
    "lent": (0.40, _scenario_slow_failures),
}


# ----------------------------------------------------------------------
# Mise en forme des lignes
# ----------------------------------------------------------------------
def _format_line(
    clock: datetime, event: SimEvent, rng: random.Random | None = None
) -> str:
    """Met un événement au format texte du moteur.

    Si ``rng`` est fourni, la ligne reste valide mais elle est écrite
    "salement" (casse, espaces, alias) pour tester la normalisation.
    """
    level, user, protocol = event.level, event.user, event.protocol
    if rng is not None:
        level = rng.choice(
            (
                level.lower(),
                f" {level.capitalize()} ",
                _LEVEL_VARIANTS.get(level, level),
            )
        )
        user = rng.choice((user.upper(), f"  {user} "))
        protocol = protocol.lower()

    if isinstance(event.payload, str):
        payload = event.payload
    else:
        payload = json.dumps(event.payload, ensure_ascii=False)

    return (
        f"{clock.isoformat(timespec='seconds')} | {level} | "
        f"{event.ip}:{event.port}/{protocol} | {user} | {payload}"
    )


def _noise_line(rng: random.Random, clock: datetime, event: SimEvent) -> str:
    """Fabrique une ligne que le pipeline devra écarter."""
    match rng.randrange(8):
        case 0:
            return ""
        case 1:
            return "     "
        case 2:
            return "# rotation du journal"
        case 3:
            return "!! bloc illisible 0x3f !!"
        case 4:
            return _format_line(clock, event._replace(ip="999.300.1.1"))
        case 5:
            return _format_line(clock, event._replace(level="DEBUG"))
        case 6:
            return _format_line(clock, event._replace(port=70000))
        case _:
            line = _format_line(clock, event)
            return f"2026-13-45T25:61:00{line[TIMESTAMP_LENGTH:]}"


# ----------------------------------------------------------------------
# Générateur principal
# ----------------------------------------------------------------------
def simulate_log_lines(
    count: int,
    seed: int = 42,
    scenarios: Iterable[str] | None = None,
    start: datetime = DEFAULT_START,
) -> Iterator[str]:
    """Génère ``count`` lignes de logs simulées, une par une.

    Args:
        count: nombre de lignes à produire.
        seed: graine du générateur aléatoire (même graine = même flux).
        scenarios: noms des scénarios à injecter (tous par défaut).
        start: horodatage de la première ligne.

    Raises:
        ValueError: si ``count`` est négatif ou un scénario inconnu.
    """
    if count < 0:
        raise ValueError("count doit être positif")
    names = list(SCENARIOS) if scenarios is None else list(scenarios)
    unknown = set(names) - set(SCENARIOS)
    if unknown:
        raise ValueError(f"scénario(s) inconnu(s) : {sorted(unknown)}")

    rng = random.Random(seed)
    # indice de ligne -> scénarios qui démarrent à cet endroit
    schedule: defaultdict[int, list[ScenarioBuilder]] = defaultdict(list)
    for name in names:
        position, builder = SCENARIOS[name]
        schedule[int(count * position)].append(builder)

    pending: deque[SimEvent] = deque()
    clock = start
    for index in range(count):
        for builder in schedule.get(index, ()):
            pending.extend(builder(rng))

        # Les événements scriptés sont mélangés au trafic normal.
        scripted = bool(pending) and rng.random() < 0.6
        event = pending.popleft() if scripted else _random_event(rng)
        clock += timedelta(seconds=rng.randint(1, 4) + event.delay)

        if scripted:
            yield _format_line(clock, event)
        elif rng.random() < NOISE_RATE:
            yield _noise_line(rng, clock, event)
        elif rng.random() < MESSY_RATE:
            yield _format_line(clock, event, rng)
        else:
            yield _format_line(clock, event)


# ----------------------------------------------------------------------
# Écriture du jeu de données
# ----------------------------------------------------------------------
def write_log_file(
    path: Path,
    count: int,
    seed: int = 42,
    scenarios: Iterable[str] | None = None,
) -> int:
    """Écrit ``count`` lignes simulées dans ``path`` (au fil de l'eau)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    written = 0
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        for line in simulate_log_lines(count, seed, scenarios):
            handle.write(f"{line}\n")
            written += 1
    return written


# (nom du fichier, graine, scénarios injectés)
DATASET: tuple[tuple[str, int, tuple[str, ...]], ...] = (
    ("serveur_auth.log", 11, ("force_brute", "oubli")),
    ("serveur_web.log", 22, ("scan", "compromission")),
    ("serveur_interne.log", 33, ("lent",)),
)


def write_dataset(
    directory: Path = DATA_DIR, lines_per_file: int = DEFAULT_LINES
) -> list[Path]:
    """(Re)génère les trois fichiers du jeu de données de test."""
    paths = []
    for filename, seed, scenarios in DATASET:
        path = directory / filename
        write_log_file(path, lines_per_file, seed, scenarios)
        paths.append(path)
    return paths


def main(argv: Sequence[str] | None = None) -> int:
    """Point d'entrée : ``python -m log_engine.simulator``."""
    parser = argparse.ArgumentParser(
        prog="python -m log_engine.simulator",
        description="Génère des fichiers de logs simulés.",
    )
    parser.add_argument(
        "-o", "--output", type=Path, default=None,
        help="fichier unique à écrire (défaut : jeu de test dans data/)",
    )
    parser.add_argument(
        "-n", "--lines", type=int, default=DEFAULT_LINES,
        help="nombre de lignes par fichier (défaut : %(default)s)",
    )
    parser.add_argument(
        "--seed", type=int, default=42,
        help="graine aléatoire du fichier unique (défaut : %(default)s)",
    )
    args = parser.parse_args(argv)

    try:
        if args.output is None:
            for path in write_dataset(DATA_DIR, args.lines):
                print(f"{path} : {args.lines} lignes")
        else:
            written = write_log_file(args.output, args.lines, args.seed)
            print(f"{args.output} : {written} lignes")
    except (OSError, ValueError) as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
