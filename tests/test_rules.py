"""Tests du module 4 : moteur de règles (*args / **kwargs)."""

from typing import Any

import pytest

from log_engine.aggregation import Aggregates, aggregate
from log_engine.models import Alert
from log_engine.rules import (
    AVAILABLE_RULES,
    apply_security_rules,
    rule_blacklisted_ips,
    rule_brute_force,
    rule_error_burst,
    rule_rejected_lines,
    rule_sensitive_ports,
)
from tests.conftest import make_auth_events, make_record


# --- Fonction maître -----------------------------------------------------
def test_every_rule_receives_the_configuration() -> None:
    received: list[dict[str, Any]] = []

    def first_rule(**config: Any) -> list[Alert]:
        received.append(config)
        return [Alert("r1", "WARNING", "cible", "message")]

    def second_rule(**config: Any) -> list[Alert]:
        received.append(config)
        return []

    alerts = apply_security_rules(first_rule, second_rule, threshold=3, x="y")

    assert received == [{"threshold": 3, "x": "y"}] * 2
    assert alerts == [Alert("r1", "WARNING", "cible", "message")]


def test_accepts_any_number_of_rules_including_lambdas() -> None:
    assert apply_security_rules() == []

    alerts = apply_security_rules(
        lambda **_: [Alert("a", "INFO", "x", "1")],
        lambda **_: [Alert("b", "INFO", "y", "2")],
        lambda **_: [Alert("c", "INFO", "z", "3")],
    )

    assert [alert.rule for alert in alerts] == ["a", "b", "c"]


def test_alerts_are_sorted_by_severity() -> None:
    alerts = apply_security_rules(
        lambda **_: [Alert("faible", "WARNING", "x", "")],
        lambda **_: [Alert("grave", "CRITICAL", "x", "")],
        lambda **_: [Alert("moyenne", "ERROR", "x", "")],
    )

    assert [alert.rule for alert in alerts] == ["grave", "moyenne", "faible"]


def test_non_callable_rule_is_rejected() -> None:
    with pytest.raises(TypeError):
        apply_security_rules("pas une fonction")  # type: ignore[arg-type]


def test_failing_rule_does_not_block_the_others() -> None:
    def broken_rule(**_: Any) -> list[Alert]:
        raise ValueError("configuration invalide")

    alerts = apply_security_rules(
        broken_rule, lambda **_: [Alert("ok", "INFO", "x", "")]
    )

    assert [alert.rule for alert in alerts] == ["ok"]


# --- Règles --------------------------------------------------------------
def test_rule_brute_force_severity_depends_on_outcome() -> None:
    stats = Aggregates()
    stats.auth_events["203.0.113.45"].extend(make_auth_events("FFFFFF"))
    stats.auth_events["198.51.100.23"].extend(make_auth_events("FFFFFS"))

    alerts = apply_security_rules(rule_brute_force, stats=stats, threshold=5)

    assert [(alert.target, alert.severity) for alert in alerts] == [
        ("198.51.100.23", "CRITICAL"),
        ("203.0.113.45", "ERROR"),
    ]


def test_rule_brute_force_uses_dynamic_threshold() -> None:
    stats = Aggregates()
    stats.auth_events["ip"].extend(make_auth_events("FFF"))

    assert apply_security_rules(rule_brute_force, stats=stats) == []
    assert len(apply_security_rules(rule_brute_force, stats=stats,
                                    threshold=3)) == 1


def test_rule_blacklisted_ips() -> None:
    stats = aggregate([make_record(ip="203.0.113.45", level="ERROR")])

    alerts = rule_blacklisted_ips(
        stats=stats, blacklist=frozenset({"203.0.113.45", "192.0.2.66"})
    )

    assert [alert.target for alert in alerts] == ["203.0.113.45"]
    assert "1 erreur" in alerts[0].message


def test_rule_error_burst() -> None:
    stats = aggregate(make_record(level="ERROR") for _ in range(4))

    assert rule_error_burst(stats=stats, max_errors=4) == []
    assert len(rule_error_burst(stats=stats, max_errors=3)) == 1


def test_rule_sensitive_ports() -> None:
    stats = aggregate(
        [
            make_record(payload=("10.0.0.5", 443, "TCP")),
            make_record(payload=("10.0.0.6", 22, "TCP"), ip="192.168.1.99"),
        ]
    )

    alerts = rule_sensitive_ports(stats=stats)

    assert [alert.target for alert in alerts] == ["192.168.1.99"]
    assert "10.0.0.6:22/TCP" in alerts[0].message


def test_rule_rejected_lines() -> None:
    healthy = {"lignes_lues": 100, "enregistrements_valides": 95}
    corrupted = {"lignes_lues": 100, "enregistrements_valides": 40}

    assert rule_rejected_lines(counters=healthy) == []
    assert rule_rejected_lines() == []
    alerts = rule_rejected_lines(counters=corrupted)
    assert "60%" in alerts[0].message


def test_registry_maps_names_to_functions() -> None:
    assert AVAILABLE_RULES["force_brute"] is rule_brute_force
    assert all(callable(rule) for rule in AVAILABLE_RULES.values())
