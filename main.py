"""Point d'entrée du moteur d'analyse de logs (CLI).

Le script pilote l'ensemble du pipeline :

    ingestion -> transformation -> agrégation -> règles -> audit

Exemples ::

    python main.py                              # jeu de test (data/*.log)
    python main.py data/serveur_web.log -t 4    # un fichier, seuil à 4
    python main.py --preview 5                  # aperçu des enregistrements
    python main.py --simulate 200000 --memory   # flux simulé + mémoire
    python main.py --rules force_brute liste_noire
"""

import argparse
import logging
import sys
import time
import tracemalloc
from collections import defaultdict
from collections.abc import Iterator, Mapping, Sequence
from itertools import islice
from pathlib import Path
from typing import Any

from log_engine import __version__
from log_engine.aggregation import (
    aggregate,
    compare_with_blacklist,
    load_blacklist,
)
from log_engine.audit import build_audit_report, export_audit_report
from log_engine.config import (
    DATA_DIR,
    DEFAULT_BLACKLIST_FILE,
    DEFAULT_BRUTE_FORCE_THRESHOLD,
    DEFAULT_BRUTE_FORCE_WINDOW,
    DEFAULT_MAX_ERRORS_PER_IP,
    REPORT_DIR,
)
from log_engine.exceptions import LogEngineError
from log_engine.ingestion import read_log_sources
from log_engine.models import RecordPredicate
from log_engine.pipeline import build_pipeline, format_record
from log_engine.reporting import (
    build_security_report,
    display_path,
    export_json,
    format_table,
    render_report,
    title,
)
from log_engine.rules import AVAILABLE_RULES, apply_security_rules
from log_engine.simulator import simulate_log_lines


# ----------------------------------------------------------------------
# Ligne de commande
# ----------------------------------------------------------------------
def positive_int(text: str) -> int:
    """Type argparse : entier strictement positif."""
    try:
        value = int(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"entier attendu, reçu {text!r}"
        ) from exc
    if value < 1:
        raise argparse.ArgumentTypeError("la valeur doit être >= 1")
    return value


def parse_arguments(argv: Sequence[str] | None = None) -> argparse.Namespace:
    """Déclare et lit les options de la ligne de commande."""
    parser = argparse.ArgumentParser(
        description="Moteur de traitement et d'analyse de logs sécurisé.",
        epilog="Sans argument, analyse le jeu de test du dossier data/.",
    )
    parser.add_argument(
        "sources", nargs="*", type=Path,
        help="fichiers de logs à analyser, lus l'un après l'autre",
    )
    parser.add_argument(
        "--simulate", type=positive_int, default=0, metavar="N",
        help="ajoute un flux simulé de N lignes (jamais stocké en mémoire)",
    )
    parser.add_argument(
        "--seed", type=int, default=42,
        help="graine du flux simulé (défaut : %(default)s)",
    )
    parser.add_argument(
        "-b", "--blacklist", type=Path, default=DEFAULT_BLACKLIST_FILE,
        help="fichier de la liste noire d'IP (défaut : %(default)s)",
    )
    parser.add_argument(
        "-t", "--threshold", type=positive_int,
        default=DEFAULT_BRUTE_FORCE_THRESHOLD,
        help="échecs consécutifs = force brute (défaut : %(default)s)",
    )
    parser.add_argument(
        "-w", "--window", type=positive_int,
        default=DEFAULT_BRUTE_FORCE_WINDOW,
        help="durée maximale de la série, en secondes "
             "(défaut : %(default)s)",
    )
    parser.add_argument(
        "--max-errors", type=positive_int,
        default=DEFAULT_MAX_ERRORS_PER_IP,
        help="erreurs tolérées par IP (défaut : %(default)s)",
    )
    parser.add_argument(
        "--rules", nargs="+", choices=sorted(AVAILABLE_RULES),
        default=list(AVAILABLE_RULES), metavar="REGLE",
        help="règles à appliquer (défaut : toutes) parmi : "
             + ", ".join(sorted(AVAILABLE_RULES)),
    )
    parser.add_argument(
        "--ignore-ip", nargs="+", default=[], metavar="IP",
        help="adresses à exclure de l'analyse (sondes de supervision...)",
    )
    parser.add_argument(
        "--preview", type=positive_int, default=0, metavar="N",
        help="affiche les N premiers enregistrements normalisés",
    )
    parser.add_argument(
        "--top", type=positive_int, default=5,
        help="taille des classements (défaut : %(default)s)",
    )
    parser.add_argument(
        "--report-dir", type=Path, default=REPORT_DIR,
        help="dossier des rapports JSON (défaut : %(default)s)",
    )
    parser.add_argument(
        "--memory", action="store_true",
        help="mesure le pic mémoire avec tracemalloc (plus lent)",
    )
    parser.add_argument(
        "-v", "--verbose", action="store_true",
        help="affiche le détail des lignes rejetées",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    return parser.parse_args(argv)


# ----------------------------------------------------------------------
# Étapes du pipeline
# ----------------------------------------------------------------------
def resolve_sources(args: argparse.Namespace) -> list[Path]:
    """Détermine les fichiers à lire d'après la ligne de commande."""
    if args.sources:
        return list(args.sources)
    if args.simulate:
        return []
    sources = sorted(DATA_DIR.glob("*.log"))
    if not sources:
        raise LogEngineError(
            f"aucun fichier .log dans {DATA_DIR} ; générez le jeu de test "
            "avec : python -m log_engine.simulator"
        )
    return sources


def open_stream(
    sources: Sequence[Path], simulated: int = 0, seed: int = 42
) -> Iterator[str]:
    """Flux unique de lignes : les fichiers, puis le flux simulé."""
    yield from read_log_sources(sources)
    if simulated:
        yield from simulate_log_lines(simulated, seed=seed)


def show_preview(
    sources: Sequence[Path], args: argparse.Namespace,
    extra_filters: Sequence[RecordPredicate] = (),
) -> None:
    """Affiche les premiers enregistrements normalisés.

    Grâce aux itérateurs paresseux, seules les quelques lignes
    nécessaires sont lues, quelle que soit la taille des fichiers.
    """
    lines = open_stream(sources, args.simulate, args.seed)
    records = build_pipeline(lines, extra_filters=extra_filters)
    formatted = map(format_record, records)
    print(title(f"APERÇU : {args.preview} PREMIERS ENREGISTREMENTS"))
    for text in islice(formatted, args.preview):
        print(text)


def render_performance(
    counters: Mapping[str, int],
    sources: Sequence[Path],
    elapsed: float,
) -> str:
    """Section performances : volume, durée et mémoire."""
    read = counters.get("lignes_lues", 0)
    size = sum(path.stat().st_size for path in sources if path.is_file())
    lines = [
        title("PERFORMANCES"),
        f"Lignes lues       : {read}",
        f"Taille des sources : {size / 1024:.0f} Ko (hors flux simulé)",
        f"Durée             : {elapsed:.2f} s"
        f" ({read / elapsed:,.0f} lignes/s)".replace(",", " "),
    ]
    if tracemalloc.is_tracing():
        _, peak = tracemalloc.get_traced_memory()
        lines.append(f"Pic mémoire       : {peak / 1024:.0f} Ko")
    return "\n".join(lines)


def render_audit(report: Mapping[str, Any]) -> str:
    """Section audit : résumé de l'introspection des portées."""
    summary = report["resume"]
    variables = report["portee_locale"].get("variables", [])
    rows = [
        (item["nom"], item["type"], item["taille_octets"], item["apercu"])
        for item in variables
    ]
    return "\n".join(
        [
            title("AUDIT DE L'ÉTAT D'EXÉCUTION (globals / locals)"),
            f"Variables locales du pipeline : {summary['variables_locales']}",
            f"Noms dans la portée globale   : {summary['noms_globaux']}",
            f"Modules Python chargés        : {summary['modules_charges']}",
            "",
            format_table(("Variable locale", "Type", "Octets", "Aperçu"),
                         rows),
        ]
    )


def run(args: argparse.Namespace) -> int:
    """Exécute le pipeline complet et renvoie le code de sortie."""
    started = time.perf_counter()
    if args.memory:
        tracemalloc.start()

    sources = resolve_sources(args)
    blacklist = load_blacklist(args.blacklist)

    # Filtres supplémentaires : des fonctions passées au pipeline.
    extra_filters: list[RecordPredicate] = []
    if args.ignore_ip:
        ignored = frozenset(args.ignore_ip)
        extra_filters.append(lambda record: record["ip"] not in ignored)

    if args.preview:
        show_preview(sources, args, extra_filters)

    # Modules 1 et 2 : on assemble le pipeline. À ce stade aucune ligne
    # n'a encore été lue, tout est paresseux.
    counters: defaultdict[str, int] = defaultdict(int)
    lines = open_stream(sources, args.simulate, args.seed)
    records = build_pipeline(lines, counters, extra_filters)

    # Module 3 : l'agrégation consomme le flux, une ligne à la fois.
    stats = aggregate(records)
    if not counters["lignes_lues"]:
        raise LogEngineError("aucune ligne n'a pu être lue")
    comparisons = compare_with_blacklist(
        stats.active_ips, stats.error_ips, blacklist
    )

    # Module 4 : les règles sont des fonctions passées en *args, leur
    # configuration voyage en **kwargs.
    rules = [AVAILABLE_RULES[name] for name in args.rules]
    alerts = apply_security_rules(
        *rules,
        stats=stats,
        counters=counters,
        blacklist=blacklist,
        threshold=args.threshold,
        window=args.window,
        max_errors=args.max_errors,
    )

    print(render_report(stats, counters, blacklist, comparisons, alerts,
                        args.top))
    elapsed = time.perf_counter() - started
    print(render_performance(counters, sources, elapsed))

    security_path = export_json(
        build_security_report(stats, counters, comparisons, alerts),
        args.report_dir / "rapport_securite.json",
    )

    # Module 4 : audit. locals() et globals() sont appelées ici, au
    # coeur du pipeline, pour photographier son état d'exécution.
    audit_report = build_audit_report(locals(), globals())
    audit_path = export_audit_report(
        audit_report, args.report_dir / "rapport_audit.json"
    )
    print(render_audit(audit_report))

    print(title("RAPPORTS EXPORTÉS"))
    print(f"Analyse de sécurité : {display_path(security_path)}")
    print(f"Audit d'exécution   : {display_path(audit_path)}")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Lance le moteur et traduit les erreurs en code de sortie."""
    args = parse_arguments(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(levelname)s: %(message)s",
    )
    try:
        return run(args)
    except LogEngineError as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"Erreur d'écriture des rapports : {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nAnalyse interrompue.", file=sys.stderr)
        return 130
    finally:
        if tracemalloc.is_tracing():
            tracemalloc.stop()


if __name__ == "__main__":
    sys.exit(main())
