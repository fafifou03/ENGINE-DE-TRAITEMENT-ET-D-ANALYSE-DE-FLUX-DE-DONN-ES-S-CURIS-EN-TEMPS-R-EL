"""Mise en forme des résultats : affichage console et export JSON.

Ce module ne calcule rien : il présente ce que les modules d'agrégation
et de règles ont produit.
"""

import ipaddress
import json
import textwrap
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

from log_engine.aggregation import Aggregates
from log_engine.config import ERROR_LEVELS, SEVERITY_LEVELS
from log_engine.models import Alert

WIDTH = 72
MAX_LISTED_IPS = 3

# Libellés des comparaisons avec la liste noire (clé -> texte, opération)
COMPARISON_LABELS: dict[str, tuple[str, str]] = {
    "surveillance": ("IP à surveiller", "actives | blacklist"),
    "blacklistees_actives": ("Blacklistées actives", "actives & blacklist"),
    "blacklistees_inactives": (
        "Blacklistées jamais vues", "blacklist - actives",
    ),
    "erreurs_hors_blacklist": (
        "En erreur, hors blacklist", "erreurs - blacklist",
    ),
    "actives_ou_blacklistees": ("IP exclusives", "actives ^ blacklist"),
    "divergences": ("Divergences", "erreurs ^ blacklist"),
}


def ip_sort_key(ip: str) -> tuple[int, int]:
    """Clé de tri numérique d'une IP (10.0.0.2 avant 10.0.0.10)."""
    address = ipaddress.ip_address(ip)
    return (address.version, int(address))


def sort_ips(ips: Iterable[str]) -> list[str]:
    """Trie des adresses IP dans l'ordre numérique."""
    return sorted(ips, key=ip_sort_key)


def title(text: str) -> str:
    """Titre de section encadré."""
    return f"\n{'=' * WIDTH}\n {text}\n{'=' * WIDTH}"


def _align(cell: object, width: int) -> str:
    """Aligne les nombres à droite et le texte à gauche."""
    if isinstance(cell, (int, float)):
        return f"{cell:>{width}}"
    return f"{str(cell):<{width}}"


def format_table(
    headers: Sequence[str], rows: Iterable[Sequence[object]]
) -> str:
    """Construit un tableau texte dont les colonnes sont alignées."""
    body = [tuple(row) for row in rows]
    widths = [
        max([len(header)] + [len(str(row[index])) for row in body])
        for index, header in enumerate(headers)
    ]
    lines = [
        "  ".join(_align(header, width)
                  for header, width in zip(headers, widths)),
        "  ".join("-" * width for width in widths),
    ]
    lines.extend(
        "  ".join(_align(cell, width) for cell, width in zip(row, widths))
        for row in body
    )
    return "\n".join(lines)


def percent(part: int, total: int) -> str:
    """Pourcentage formaté, sans division par zéro."""
    return f"{part / total:.1%}" if total else "-"


def render_flow(counters: Mapping[str, int], stats: Aggregates) -> str:
    """Section 'flux traité' : ce qui est entré, ce qui a été écarté."""
    read = counters.get("lignes_lues", 0)
    useful = counters.get("lignes_utiles", 0)
    parsed = counters.get("lignes_parsees", 0)
    valid = counters.get("enregistrements_valides", 0)
    retained = counters.get("enregistrements_retenus", 0)
    rows = [
        ("Lignes lues", read, ""),
        ("  vides ou commentaires", read - useful, "filter(None, ...)"),
        ("  illisibles (format)", useful - parsed, "filter(None, ...)"),
        ("  invalides (niveau, IP, port)", parsed - valid, "filter(lambda)"),
        ("  ignorées à la demande", valid - retained, "filtres appelant"),
        ("Enregistrements analysés", retained, percent(retained, read)),
    ]
    lines = [title("FLUX TRAITÉ"), format_table(("", "Nombre", ""), rows)]
    if stats.first_seen and stats.last_seen:
        lines.append(
            f"\nPériode couverte : {stats.first_seen:%d/%m/%Y %H:%M:%S}"
            f" -> {stats.last_seen:%d/%m/%Y %H:%M:%S}"
        )
    return "\n".join(lines)


def render_counts(stats: Aggregates, top: int) -> str:
    """Sections de comptage : niveaux, catégories, utilisateurs."""
    level_rows = [
        (level, stats.by_level.get(level, 0),
         percent(stats.by_level.get(level, 0), stats.total))
        for level in SEVERITY_LEVELS
    ]
    category_rows = [
        (category, count, percent(count, stats.total))
        for category, count in sorted(
            stats.by_category.items(), key=lambda item: item[1], reverse=True
        )
    ]
    top_users = sorted(
        stats.by_user.items(), key=lambda item: item[1], reverse=True
    )[:top]
    user_rows = [
        (
            user,
            count,
            sum(
                stats.levels_by_user[user].get(level, 0)
                for level in ERROR_LEVELS
            ),
        )
        for user, count in top_users
    ]
    return "\n".join(
        [
            title("RÉPARTITION PAR NIVEAU DE SÉVÉRITÉ"),
            format_table(("Niveau", "Nombre", "Part"), level_rows),
            title("RÉPARTITION PAR CATÉGORIE (routage match-case)"),
            format_table(("Catégorie", "Nombre", "Part"), category_rows),
            title(f"{top} UTILISATEURS LES PLUS ACTIFS"),
            format_table(
                ("Utilisateur", "Événements", "dont erreurs"), user_rows
            ),
        ]
    )


def render_ip_analysis(
    stats: Aggregates,
    blacklist: frozenset[str],
    comparisons: Mapping[str, frozenset[str]],
) -> str:
    """Section ensembles : IP uniques et croisement avec la blacklist."""
    lines = [
        title("ADRESSES IP : ENSEMBLES ET LISTE NOIRE"),
        f"IP actives uniques        : {len(stats.active_ips)}",
        f"IP ayant généré une erreur : {len(stats.error_ips)}",
        f"IP en liste noire          : {len(blacklist)}",
        "",
    ]
    rows = []
    details = []
    for key, ips in comparisons.items():
        label, operation = COMPARISON_LABELS.get(key, (key, ""))
        listed = sort_ips(ips)
        shown = ", ".join(listed[:MAX_LISTED_IPS]) or "-"
        if len(listed) > MAX_LISTED_IPS:
            shown += f", ... (+{len(listed) - MAX_LISTED_IPS})"
        rows.append((label, operation, len(listed)))
        details.append(f"  {label:<25} : {shown}")
    lines.append(format_table(("Ensemble", "Opération", "Nb"), rows))
    lines.append("\nDétail des adresses :")
    lines.extend(details)
    return "\n".join(lines)


def render_alerts(alerts: Sequence[Alert]) -> str:
    """Section alertes de sécurité."""
    lines = [title(f"ALERTES DE SÉCURITÉ ({len(alerts)})")]
    if not alerts:
        lines.append("Aucune alerte.")
    indent = " " * 11
    for alert in alerts:
        lines.append(
            f"[{alert.severity:<8}] {alert.rule:<15} {alert.target}"
        )
        lines.append(
            textwrap.fill(
                alert.message,
                width=WIDTH,
                initial_indent=indent,
                subsequent_indent=indent,
            )
        )
    return "\n".join(lines)


def render_report(
    stats: Aggregates,
    counters: Mapping[str, int],
    blacklist: frozenset[str],
    comparisons: Mapping[str, frozenset[str]],
    alerts: Sequence[Alert],
    top: int = 5,
) -> str:
    """Assemble le rapport complet affiché en console."""
    return "\n".join(
        [
            render_flow(counters, stats),
            render_counts(stats, top),
            render_ip_analysis(stats, blacklist, comparisons),
            render_alerts(alerts),
        ]
    )


def build_security_report(
    stats: Aggregates,
    counters: Mapping[str, int],
    comparisons: Mapping[str, frozenset[str]],
    alerts: Sequence[Alert],
) -> dict[str, Any]:
    """Résumé de l'analyse sous une forme sérialisable en JSON."""
    first, last = stats.first_seen, stats.last_seen
    return {
        "flux": dict(counters),
        "periode": {
            "debut": first.isoformat() if first else None,
            "fin": last.isoformat() if last else None,
        },
        "par_niveau": dict(stats.by_level),
        "par_categorie": dict(stats.by_category),
        "par_utilisateur": dict(stats.by_user),
        "erreurs_par_ip": dict(stats.errors_by_ip),
        "ip_actives": sort_ips(stats.active_ips),
        "ip_en_erreur": sort_ips(stats.error_ips),
        "comparaison_liste_noire": {
            name: sort_ips(ips) for name, ips in comparisons.items()
        },
        "alertes": [alert._asdict() for alert in alerts],
    }


def display_path(path: Path) -> str:
    """Chemin relatif au dossier courant quand c'est possible."""
    try:
        return str(path.resolve().relative_to(Path.cwd()))
    except ValueError:
        return str(path)


def export_json(data: Mapping[str, Any], path: str | Path) -> Path:
    """Écrit ``data`` dans un fichier JSON et renvoie son chemin."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("w", encoding="utf-8") as handle:
        json.dump(data, handle, ensure_ascii=False, indent=2)
    return target
