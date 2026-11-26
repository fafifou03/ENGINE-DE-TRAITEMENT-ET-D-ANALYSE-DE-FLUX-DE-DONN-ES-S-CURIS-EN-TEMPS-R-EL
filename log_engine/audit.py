"""Module 4 - Audit système et introspection dynamique.

Le module décrit les variables actuellement chargées en mémoire à
partir des dictionnaires renvoyés par ``globals()`` et ``locals()``,
puis exporte le résultat dans un rapport JSON (audit / débogage).

Point important : ``globals()`` et ``locals()`` décrivent la portée de
**l'endroit où elles sont appelées**. Pour auditer le pipeline, c'est
donc l'appelant qui capture ses portées et nous les transmet ::

    report = build_audit_report(locals(), globals())

Appelée sans argument, la fonction audite le module d'audit lui-même.
"""

import json
import os
import platform
import sys
import tracemalloc
from collections import defaultdict
from collections.abc import Mapping, Sized
from datetime import datetime
from pathlib import Path
from types import ModuleType
from typing import Any

PACKAGE_NAME = __name__.split(".", maxsplit=1)[0]
MAX_PREVIEW_LENGTH = 40
MASK = "*** masqué ***"
# Un rapport d'audit ne doit jamais faire fuiter un secret : la valeur
# d'une variable dont le nom contient l'un de ces mots est masquée.
SENSITIVE_MARKERS = ("password", "passwd", "secret", "token", "api_key")


def is_sensitive(name: str) -> bool:
    """Indique si un nom de variable laisse penser à un secret."""
    lowered = name.lower()
    return any(marker in lowered for marker in SENSITIVE_MARKERS)


def kind_of(value: object) -> str:
    """Classe une valeur : module, classe, fonction ou variable."""
    match value:
        case ModuleType():
            return "modules"
        case type():
            return "classes"
        case _ if callable(value):
            return "fonctions"
        case _:
            return "variables"


def describe_value(value: object) -> str:
    """Donne un aperçu court d'une valeur, sans la recopier en entier."""
    match value:
        case None | bool() | int() | float() | str() | bytes():
            text = repr(value)
        case Path() | datetime():
            text = str(value)
        case ModuleType():
            return f"module {value.__name__}"
        case type():
            return f"classe {value.__qualname__}"
        case Sized():
            # Pour une collection on donne sa taille, pas son contenu :
            # elle peut contenir des milliers d'éléments.
            return f"{len(value)} élément(s)"
        case _ if callable(value):
            return f"fonction {getattr(value, '__qualname__', '?')}"
        case _:
            return f"objet {type(value).__name__}"

    if len(text) > MAX_PREVIEW_LENGTH:
        return f"{text[:MAX_PREVIEW_LENGTH]}..."
    return text


def inspect_scope(
    scope: Mapping[str, object]
) -> dict[str, list[dict[str, Any]]]:
    """Décrit toutes les variables d'une portée, groupées par nature.

    ``scope`` est le dictionnaire renvoyé par ``globals()`` ou
    ``locals()``. La taille indiquée est celle de ``sys.getsizeof`` :
    elle ne compte pas les objets contenus (taille superficielle).
    """
    groups: defaultdict[str, list[dict[str, Any]]] = defaultdict(list)

    for name in sorted(scope):
        if name.startswith("__") and name.endswith("__"):
            # Variables internes de Python (__name__, __doc__, ...).
            continue

        value = scope[name]
        groups[kind_of(value)].append(
            {
                "nom": name,
                "type": type(value).__name__,
                "taille_octets": sys.getsizeof(value, 0),
                "apercu": (
                    MASK if is_sensitive(name) else describe_value(value)
                ),
            }
        )

    return dict(groups)


def memory_usage() -> dict[str, int] | None:
    """Mémoire suivie par ``tracemalloc`` (``None`` si inactif)."""
    if not tracemalloc.is_tracing():
        return None
    current, peak = tracemalloc.get_traced_memory()
    return {"actuelle_octets": current, "pic_octets": peak}


def build_audit_report(
    local_scope: Mapping[str, object] | None = None,
    global_scope: Mapping[str, object] | None = None,
) -> dict[str, Any]:
    """Construit le rapport d'audit de l'état d'exécution.

    Args:
        local_scope: résultat de ``locals()`` chez l'appelant.
        global_scope: résultat de ``globals()`` chez l'appelant.

    Returns:
        Un dictionnaire sérialisable en JSON.
    """
    if global_scope is None:
        # Portée globale du module dans lequel ce code est écrit.
        global_scope = globals()
    if local_scope is None:
        # Portée locale de cette fonction (ses deux paramètres).
        local_scope = locals()

    local_report = inspect_scope(local_scope)
    global_report = inspect_scope(global_scope)
    engine_modules = sorted(
        name
        for name in sys.modules
        if name == PACKAGE_NAME or name.startswith(f"{PACKAGE_NAME}.")
    )

    return {
        "genere_le": datetime.now().isoformat(timespec="seconds"),
        "environnement": {
            "python": platform.python_version(),
            "plateforme": platform.platform(),
            "executable": sys.executable,
            "environnement_virtuel": sys.prefix != sys.base_prefix,
            "pid": os.getpid(),
        },
        "memoire": memory_usage(),
        "resume": {
            "variables_locales": sum(map(len, local_report.values())),
            "noms_globaux": sum(map(len, global_report.values())),
            "modules_charges": len(sys.modules),
        },
        "modules_du_moteur": engine_modules,
        "portee_locale": local_report,
        "portee_globale": global_report,
    }


def export_audit_report(report: Mapping[str, Any], path: str | Path) -> Path:
    """Écrit le rapport d'audit au format JSON et renvoie son chemin."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("w", encoding="utf-8") as handle:
        json.dump(report, handle, ensure_ascii=False, indent=2)
    return target
