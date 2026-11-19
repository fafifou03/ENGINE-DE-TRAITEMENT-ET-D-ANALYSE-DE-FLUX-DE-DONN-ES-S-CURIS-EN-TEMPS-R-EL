"""Outils partagés par les tests."""

from datetime import datetime, timedelta

import pytest

from log_engine.models import AuthEvent, LogRecord, Payload

START = datetime(2026, 11, 2, 8, 0, 0)


def make_record(
    level: str = "INFO",
    ip: str = "192.168.1.10",
    user: str = "alice",
    payload: Payload = "Connection established",
    category: str = "message",
    seconds: int = 0,
) -> LogRecord:
    """Fabrique un enregistrement déjà normalisé."""
    return {
        "timestamp": START + timedelta(seconds=seconds),
        "level": level,
        "ip": ip,
        "connection": (ip, 50000, "TCP"),
        "user": user,
        "payload": payload,
        "category": category,
    }


def make_auth_events(
    pattern: str, step: int = 5, user: str = "admin"
) -> list[AuthEvent]:
    """Fabrique une suite de tentatives : 'F' = échec, 'S' = succès."""
    return [
        AuthEvent(START + timedelta(seconds=index * step), mark == "S", user)
        for index, mark in enumerate(pattern)
    ]


@pytest.fixture
def sample_lines() -> list[str]:
    """Petit flux mélangeant lignes valides, sales et inexploitables."""
    return [
        '2026-11-02T08:00:01 | INFO | 192.168.1.10:50001/TCP | alice | '
        '{"event": "login_success", "method": "sso"}',
        "",
        "   ",
        "# commentaire",
        "!! bloc illisible !!",
        '2026-11-02T08:00:02 |  warn  | 192.168.1.11:50002/tcp |  BOB  | '
        'Disk   usage at 91%',
        '2026-11-02T08:00:03 | ERROR | 999.300.1.1:50003/TCP | eve | oups',
        '2026-11-02T08:00:04 | DEBUG | 192.168.1.12:50004/TCP | eve | oups',
        '2026-11-02T08:00:05 | INFO | 192.168.1.12:70000/TCP | eve | oups',
        '2026-11-02T08:00:06 | INFO | 192.168.1.13:50006/TCP | chloe | '
        '["10.0.0.6", 22, "TCP"]',
        '2026-11-02T08:00:07 | ERROR | 192.168.1.14:50007/TCP | david | '
        '{"event": "http_request", "code": 500}',
    ]
