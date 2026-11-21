"""Tests du module 2 : filter / map / lambda et routage match-case."""

from collections import defaultdict
from collections.abc import Iterator

import pytest

from log_engine.models import Payload
from log_engine.pipeline import (
    build_pipeline,
    format_record,
    is_valid_ip,
    normalize_record,
    route_log,
)
from tests.conftest import make_record


# --- Normalisation -------------------------------------------------------
def test_normalize_record_cleans_fields() -> None:
    dirty = make_record(level="  warn ", user="  BOB ", payload="a   b  c")
    dirty["connection"] = ("192.168.1.10", 50000, "tcp")

    clean = normalize_record(dirty)

    assert clean["level"] == "WARNING"
    assert clean["user"] == "bob"
    assert clean["connection"] == ("192.168.1.10", 50000, "TCP")
    assert clean["payload"] == "a b c"
    assert dirty["level"] == "  warn "  # l'original n'est pas modifié


def test_normalize_record_names_anonymous_users() -> None:
    assert normalize_record(make_record(user="-"))["user"] == "anonyme"


def test_normalize_record_lowercases_json_keys() -> None:
    record = normalize_record(make_record(payload={"Event": "x", "CODE": 1}))

    assert record["payload"] == {"event": "x", "code": 1}


def test_format_record_uses_all_fields() -> None:
    text = format_record(make_record(level="ERROR", user="alice"))

    assert "[ERROR   ]" in text
    assert "alice" in text
    assert "192.168.1.10:50000" in text


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("192.168.1.10", True),
        ("::1", True),
        ("999.300.1.1", False),
        ("serveur", False),
    ],
)
def test_is_valid_ip(value: str, expected: bool) -> None:
    assert is_valid_ip(value) is expected


# --- Routage match-case --------------------------------------------------
@pytest.mark.parametrize(
    ("entry", "category"),
    [
        # Format 1 : chaîne brute
        ("Connection established", "message"),
        ("   ", "vide"),
        # Format 2 : tuple de connexion
        (("10.0.0.5", 443, "TCP"), "connexion"),
        (("10.0.0.6", 22, "TCP"), "connexion_sensible"),
        # Format 3 : dictionnaire
        ({"level": "ERROR", "code": 500}, "erreur_serveur"),
        ({"level": "CRITICAL", "code": 503}, "erreur_serveur"),
        ({"level": "ERROR", "code": 403}, "erreur_client"),
        ({"level": "INFO", "code": 200}, "requete"),
        ({"event": "login_failed", "code": 401}, "auth_echec"),
        ({"event": "login_success"}, "auth_succes"),
        ({"level": "ERROR"}, "erreur_systeme"),
        ({"level": "INFO"}, "evenement"),
        # Formats non prévus
        ({}, "inconnu"),
        (42, "inconnu"),
        (("10.0.0.5", "443", "TCP"), "inconnu"),
    ],
)
def test_route_log_by_format(entry: object, category: str) -> None:
    assert route_log(entry) == category


@pytest.mark.parametrize(
    ("level", "payload", "category"),
    [
        ("WARNING", {"event": "login_failed", "code": 401}, "auth_echec"),
        ("ERROR", {"event": "http_request", "code": 500}, "erreur_serveur"),
        ("INFO", ("10.0.0.7", 3389, "TCP"), "connexion_sensible"),
        ("INFO", "Session closed", "message"),
        ("CRITICAL", "Out of memory", "erreur_systeme"),
    ],
)
def test_route_log_on_full_records(
    level: str, payload: Payload, category: str
) -> None:
    record = make_record(level=level, payload=payload)

    assert route_log(record) == category


# --- Pipeline complet ----------------------------------------------------
def test_pipeline_is_lazy(sample_lines: list[str]) -> None:
    consumed: list[str] = []

    def source() -> Iterator[str]:
        for line in sample_lines:
            consumed.append(line)
            yield line

    records = build_pipeline(source())
    assert consumed == []  # assembler le pipeline ne lit rien

    next(records)
    assert len(consumed) == 1  # une seule ligne tirée pour un résultat


def test_pipeline_filters_and_counts(sample_lines: list[str]) -> None:
    counters: defaultdict[str, int] = defaultdict(int)

    records = list(build_pipeline(sample_lines, counters))

    assert [record["user"] for record in records] == [
        "alice", "bob", "chloe", "david",
    ]
    assert counters["lignes_lues"] == 11
    assert counters["lignes_utiles"] == 8  # sans vides ni commentaire
    assert counters["lignes_parsees"] == 7  # sans le bloc illisible
    assert counters["enregistrements_valides"] == 4
    assert counters["enregistrements_retenus"] == 4


def test_pipeline_normalizes_and_routes(sample_lines: list[str]) -> None:
    records = list(build_pipeline(sample_lines))

    assert [record["category"] for record in records] == [
        "auth_succes", "message", "connexion_sensible", "erreur_serveur",
    ]
    bob = records[1]
    assert bob["level"] == "WARNING"
    assert bob["payload"] == "Disk usage at 91%"
    assert bob["connection"][2] == "TCP"


def test_pipeline_applies_extra_filters(sample_lines: list[str]) -> None:
    counters: defaultdict[str, int] = defaultdict(int)
    ignored = frozenset({"192.168.1.10"})

    records = list(
        build_pipeline(
            sample_lines,
            counters,
            extra_filters=[lambda record: record["ip"] not in ignored],
        )
    )

    assert all(record["ip"] not in ignored for record in records)
    assert counters["enregistrements_valides"] == 4
    assert counters["enregistrements_retenus"] == 3
