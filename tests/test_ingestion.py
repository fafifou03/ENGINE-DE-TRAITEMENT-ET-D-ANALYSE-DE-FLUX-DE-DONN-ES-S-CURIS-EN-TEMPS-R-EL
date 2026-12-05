"""Tests du module 1 : générateurs de lecture et parsing."""

from datetime import datetime
from pathlib import Path
from types import GeneratorType

import pytest

from log_engine.exceptions import LogParseError, LogSourceError
from log_engine.ingestion import (
    parse_connection,
    parse_line,
    parse_payload,
    read_log_file,
    read_log_sources,
    safe_parse,
)

LINE = (
    "2026-11-02T08:15:42 | ERROR | 192.168.1.17:52344/TCP | alice | "
    '{"event": "login_failed", "code": 401}'
)


# --- Générateurs ---------------------------------------------------------
def test_read_log_file_is_a_lazy_generator(tmp_path: Path) -> None:
    path = tmp_path / "a.log"
    path.write_text("ligne 1\nligne 2\n", encoding="utf-8")

    lines = read_log_file(path)

    assert isinstance(lines, GeneratorType)
    assert next(lines) == "ligne 1"
    assert next(lines) == "ligne 2"
    with pytest.raises(StopIteration):
        next(lines)


def test_read_log_file_missing_raises_only_when_iterated() -> None:
    lines = read_log_file("fichier_absent.log")  # aucun accès disque ici

    with pytest.raises(LogSourceError):
        next(lines)


def test_read_log_sources_chains_files_in_order(tmp_path: Path) -> None:
    first, second = tmp_path / "1.log", tmp_path / "2.log"
    first.write_text("a\nb\n", encoding="utf-8")
    second.write_text("c\n", encoding="utf-8")

    assert list(read_log_sources([first, second])) == ["a", "b", "c"]


def test_read_log_sources_skips_unreadable_source(tmp_path: Path) -> None:
    existing = tmp_path / "ok.log"
    existing.write_text("a\n", encoding="utf-8")
    missing = tmp_path / "absent.log"

    assert list(read_log_sources([missing, existing])) == ["a"]


# --- Parsing -------------------------------------------------------------
def test_timestamps_share_a_utc_timeline() -> None:
    suffix = " | INFO | 192.0.2.1:42/TCP | alice | test"
    times = ["2026-01-01T10:00:00", "2026-01-01T10:00:00Z",
             "2026-01-01T11:00:00+01:00"]
    assert len({parse_line(t + suffix)["timestamp"] for t in times}) == 1


def test_parse_line_builds_a_dictionary() -> None:
    record = parse_line(LINE)

    assert isinstance(record, dict)
    assert record["timestamp"] == datetime(2026, 11, 2, 8, 15, 42)
    assert record["level"] == "ERROR"
    assert record["ip"] == "192.168.1.17"
    assert record["user"] == "alice"
    assert record["payload"] == {"event": "login_failed", "code": 401}


def test_connection_metadata_is_an_immutable_tuple() -> None:
    connection = parse_line(LINE)["connection"]

    assert connection == ("192.168.1.17", 52344, "TCP")
    assert isinstance(connection, tuple)
    with pytest.raises(TypeError):
        connection[1] = 80  # type: ignore[index]


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ('{"code": 200}', {"code": 200}),
        ('["10.0.0.8", 22, "TCP"]', ("10.0.0.8", 22, "TCP")),
        ("Connection established", "Connection established"),
        ('{"code": 20', '{"code": 20'),  # JSON tronqué -> texte brut
        ("[1, 2]", "[1, 2]"),  # tableau qui n'est pas une connexion
    ],
)
def test_parse_payload_formats(raw: str, expected: object) -> None:
    assert parse_payload(raw) == expected


def test_parse_connection_rejects_garbage() -> None:
    with pytest.raises(LogParseError):
        parse_connection("pas-une-connexion")


@pytest.mark.parametrize(
    "line",
    [
        "trop | peu | de champs",
        "pas-une-date | INFO | 10.0.0.1:80/TCP | bob | message",
        "2026-11-02T08:00:00 | INFO | 10.0.0.1/TCP | bob | message",
        "2026-11-02T08:00:00 | INFO | 10.0.0.1:80/TCP | bob | " + "x" * 5000,
    ],
)
def test_parse_line_rejects_malformed_lines(line: str) -> None:
    with pytest.raises(LogParseError):
        parse_line(line)
    assert safe_parse(line) is None
