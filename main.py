"""Point d'entrée du moteur d'analyse de logs (CLI).

Le script pilote l'ensemble du pipeline :

    ingestion -> transformation -> agrégation -> règles -> audit

Exemples ::

    python main.py                              # menu de démonstration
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
from log_engine.ingestion import read_log_sources, safe_parse
from log_engine.models import RecordPredicate
from log_engine.pipeline import build_pipeline, format_record, is_valid_ip
from log_engine.reporting import (
    build_security_report,
    display_path,
    export_json,
    format_table,
    render_alerts,
    render_counts,
    render_flow,
    render_ip_analysis,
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
        epilog="Sans argument, ouvre le menu sur les journaux de data/.",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--menu", action="store_true", help="menu numéroté")
    mode.add_argument("--complet", action="store_true", help="rapport complet")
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


def run(args: argparse.Namespace, section: str = "complet") -> int:
    """Exécute les étapes nécessaires à la section demandée."""
    started = time.perf_counter()
    if args.memory:
        tracemalloc.start()

    sources = resolve_sources(args)
    if section == "brut":
        lines = open_stream(sources, args.simulate, args.seed)
        print(title("LECTURE ET PARSING"))
        for line in islice(lines, args.preview or 5):
            print(f"Ligne brute : {line}")
            record = safe_parse(line)
            if record is None:
                print("Ligne illisible.")
            else:
                print(f"Dictionnaire : {record}")
                print(f"Tuple de connexion : {record['connection']}")
        return 0

    if section == "exemple":
        print(title("NORMALISATION ET VALIDATION"))
        for ip in ("192.0.2.1", "999.0.0.1"):
            line = f"2026-11-02T08:00:00 | warn | {ip}:80/tcp | BOB | test"
            print(f"Avant : {line}")
            normalized = next(build_pipeline([line]), None)
            if normalized is None:
                print(f"Rejet : adresse IP invalide ({ip}).")
            else:
                print(f"Après : {format_record(normalized)}")
        return 0

    # Filtres supplémentaires : des fonctions passées au pipeline.
    extra_filters: list[RecordPredicate] = []
    if args.ignore_ip:
        ignored = frozenset(args.ignore_ip)
        extra_filters.append(lambda record: record["ip"] not in ignored)

    if section == "apercu" or (section == "complet" and args.preview):
        show_preview(sources, args, extra_filters)
        if section == "apercu":
            return 0

    # Modules 1 et 2 : on assemble le pipeline. À ce stade aucune ligne
    # n'a encore été lue, tout est paresseux.
    counters: defaultdict[str, int] = defaultdict(int)
    lines = open_stream(sources, args.simulate, args.seed)
    records = build_pipeline(lines, counters, extra_filters)

    # Module 3 : l'agrégation consomme le flux, une ligne à la fois.
    stats = aggregate(records)
    if not counters["lignes_lues"]:
        raise LogEngineError("aucune ligne n'a pu être lue")
    if section == "flux":
        print(render_flow(counters, stats))
        return 0
    if section == "statistiques":
        print(render_counts(stats, args.top))
        return 0
    if section == "simulation":
        print(render_performance(counters, sources,
                                 time.perf_counter() - started))
        return 0
    if section == "audit":
        print(render_audit(build_audit_report(locals(), globals())))
        return 0

    blacklist = load_blacklist(args.blacklist)
    comparisons = compare_with_blacklist(
        stats.active_ips, stats.error_ips, blacklist
    )

    if section == "ip":
        print(render_ip_analysis(stats, blacklist, comparisons))
        return 0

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

    if section in ("alertes", "filtre"):
        print(render_alerts(alerts))
        return 0

    if section == "complet":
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
    if section == "complet":
        print(render_audit(audit_report))

    print(title("RAPPORTS EXPORTÉS"))
    print(f"Analyse de sécurité : {display_path(security_path)}")
    print(f"Audit d'exécution   : {display_path(audit_path)}")
    return 0


MODULES = (
    ("Module 1 - Ingestion et générateurs", (
        ("brut", "Lire les lignes, les dictionnaires et les tuples"),
        ("simulation", "Mesurer la mémoire sur un flux simulé"),
    )),
    ("Module 2 - Transformation et filtrage", (
        ("exemple", "Comparer avant et après sur deux lignes d’exemple"),
        ("apercu", "Afficher les premiers événements normalisés"),
        ("flux", "Compter les lignes retenues et rejetées"),
        ("filtre", "Exclure une IP et afficher les alertes restantes"),
    )),
    ("Module 3 - Agrégation et détection", (
        ("statistiques", "Afficher les compteurs et les utilisateurs actifs"),
        ("ip", "Comparer les IP actives à la liste noire"),
        ("force_brute", "Détecter les séries d’échecs de connexion"),
    )),
    ("Module 4 - Règles et audit", (
        ("alertes", "Tester les règles de sécurité"),
        ("audit", "Inspecter les variables du moteur"),
        ("export", "Exporter les deux rapports JSON"),
    )),
)


def choose_number(prompt: str, maximum: int) -> int:
    while True:
        answer = input(prompt).strip()
        if answer in map(str, range(maximum + 1)):
            return int(answer)
        print(f"Choisissez un numéro entre 0 et {maximum}.")


def run_selection(args: argparse.Namespace, section: str) -> None:
    options = argparse.Namespace(**vars(args))
    options.preview = args.preview or 5
    if section == "alertes":
        print(" 0. Toutes les règles sélectionnées")
        for index, name in enumerate(args.rules, 1):
            print(f"{index:2}. {name}")
        index = choose_number("Règle > ", len(args.rules))
        if index:
            options.rules = [args.rules[index - 1]]
    elif section == "force_brute":
        options.rules = ["force_brute"]
        section = "alertes"
    elif section == "filtre":
        address = input("IP à exclure [198.51.100.23] > ").strip()
        address = address or "198.51.100.23"
        if not is_valid_ip(address):
            print("Adresse IP invalide.")
            return
        options.ignore_ip = [*args.ignore_ip, address]
        print(f"IP exclue : {address}")
    elif section == "simulation":
        options.sources = []
        options.simulate = args.simulate or 20_000
    options.memory = section == "simulation" or (section == "complet"
                                                 and args.memory)
    try:
        run(options, section)
    except (LogEngineError, OSError) as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
    finally:
        if options.memory and tracemalloc.is_tracing():
            tracemalloc.stop()


def run_menu(args: argparse.Namespace) -> int:
    while True:
        print("\nMenu du moteur de logs\n 1. Lancer l’analyse complète")
        for number, (label, _) in enumerate(MODULES, 2):
            print(f"{number:2}. {label}")
        print(" 0. Quitter")
        number = choose_number("Votre choix > ", len(MODULES) + 1)
        if number == 0:
            return 0
        if number == 1:
            run_selection(args, "complet")
            continue
        label, actions = MODULES[number - 2]
        while True:
            print(f"\n{label}")
            for index, (_, description) in enumerate(actions, 1):
                print(f"{index:2}. {description}")
            print(" 0. Retour au menu principal")
            index = choose_number("Fonctionnalité > ", len(actions))
            if index == 0:
                break
            run_selection(args, actions[index - 1][0])


def main(argv: Sequence[str] | None = None) -> int:
    """Lance le moteur et traduit les erreurs en code de sortie."""
    arguments = sys.argv[1:] if argv is None else argv
    args = parse_arguments(arguments)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(levelname)s: %(message)s",
    )
    try:
        if args.menu or not arguments:
            return run_menu(args)
        return run(args)
    except EOFError:
        return 0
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
