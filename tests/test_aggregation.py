"""Tests du module 3 : defaultdict, ensembles et force brute."""

from pathlib import Path

import pytest

from log_engine.aggregation import (
    aggregate,
    compare_with_blacklist,
    detect_brute_force,
    load_blacklist,
    time_bucket,
)
from log_engine.config import DEFAULT_BLACKLIST
from tests.conftest import START, make_auth_events, make_record


# --- Accumulation (defaultdict) ------------------------------------------
def test_aggregate_counts_without_key_error() -> None:
    records = [
        make_record(level="INFO", user="alice"),
        make_record(level="ERROR", user="alice", ip="192.168.1.11"),
        make_record(level="INFO", user="bob", category="requete"),
    ]

    stats = aggregate(iter(records))

    assert stats.total == 3
    assert stats.by_level["INFO"] == 2
    assert stats.by_user["alice"] == 2
    assert stats.by_category["requete"] == 1
    assert stats.levels_by_user["alice"]["ERROR"] == 1
    # Clé jamais rencontrée : 0 et non KeyError.
    assert stats.by_level["CRITICAL"] == 0
    assert stats.levels_by_user["inconnu"]["ERROR"] == 0


def test_aggregate_builds_ip_sets() -> None:
    records = [
        make_record(ip="192.168.1.10"),
        make_record(ip="192.168.1.10"),
        make_record(ip="192.168.1.11", level="ERROR"),
        make_record(ip="192.168.1.12", level="CRITICAL"),
        make_record(ip="192.168.1.12", level="CRITICAL"),
    ]

    stats = aggregate(records)

    assert stats.active_ips == {"192.168.1.10", "192.168.1.11", "192.168.1.12"}
    assert stats.error_ips == {"192.168.1.11", "192.168.1.12"}
    assert stats.errors_by_ip["192.168.1.12"] == 2


def test_aggregate_collects_auth_events_and_targets() -> None:
    records = [
        make_record(category="auth_echec", user="root", seconds=1),
        make_record(category="auth_succes", user="root", seconds=2),
        make_record(payload=("10.0.0.6", 22, "TCP"), category="connexion"),
        make_record(payload=("10.0.0.6", 22, "TCP"), category="connexion"),
    ]

    stats = aggregate(records)

    events = list(stats.auth_events["192.168.1.10"])
    assert [event.success for event in events] == [False, True]
    assert stats.outbound_targets["192.168.1.10"] == {("10.0.0.6", 22, "TCP")}
    assert stats.first_seen == START


def test_time_bucket_rounds_to_ten_minutes() -> None:
    assert time_bucket(START.replace(minute=47)) == "2026-11-02 08:40"


# --- Ensembles (set / frozenset) -----------------------------------------
def test_load_blacklist_returns_frozenset(tmp_path: Path) -> None:
    path = tmp_path / "blacklist.txt"
    path.write_text(
        "# commentaire\n\n203.0.113.45\n  192.0.2.66  \npas-une-ip\n",
        encoding="utf-8",
    )

    blacklist = load_blacklist(path)

    assert isinstance(blacklist, frozenset)
    assert blacklist == {"203.0.113.45", "192.0.2.66"}
    with pytest.raises(AttributeError):
        blacklist.add("10.0.0.1")  # type: ignore[attr-defined]


def test_load_blacklist_falls_back_to_default(tmp_path: Path) -> None:
    assert load_blacklist(None) == DEFAULT_BLACKLIST
    assert load_blacklist(tmp_path / "absent.txt") == DEFAULT_BLACKLIST


def test_compare_with_blacklist_set_operations() -> None:
    active = {"A", "B", "C"}
    errors = {"B", "C"}
    blacklist = frozenset({"C", "D"})

    result = compare_with_blacklist(active, errors, blacklist)

    assert result["actives_ou_blacklistees"] == {"A", "B", "D"}
    assert result["surveillance"] == {"A", "B", "C", "D"}  # union
    assert result["blacklistees_actives"] == {"C"}  # intersection
    assert result["blacklistees_inactives"] == {"D"}  # différence
    assert result["erreurs_hors_blacklist"] == {"B"}  # différence
    assert result["divergences"] == {"B", "D"}  # différence symétrique
    assert all(isinstance(ips, frozenset) for ips in result.values())


# --- Force brute (while / for / break / continue / else) -----------------
def test_detects_consecutive_failures() -> None:
    attacks, cleared = detect_brute_force(
        {"203.0.113.45": make_auth_events("FFFFF")}, threshold=5
    )

    assert cleared == []
    assert len(attacks) == 1
    attack = attacks[0]
    assert attack.ip == "203.0.113.45"
    assert attack.failures == 5
    assert attack.users == ("admin",)
    assert attack.compromised is False


def test_streak_is_extended_beyond_threshold() -> None:
    attacks, _ = detect_brute_force(
        {"ip": make_auth_events("SFFFFFFFF")}, threshold=5
    )

    assert attacks[0].failures == 8


def test_success_after_streak_means_compromised() -> None:
    attacks, _ = detect_brute_force(
        {"ip": make_auth_events("FFFFFFS")}, threshold=5
    )

    assert attacks[0].failures == 6
    assert attacks[0].compromised is True


def test_success_for_another_user_keeps_attack_unconfirmed() -> None:
    events = make_auth_events("FFFFFS")
    events[-1] = events[-1]._replace(user="bob")
    attacks, _ = detect_brute_force({"ip": events})
    assert len(attacks) == 1
    assert not attacks[0].compromised


def test_success_breaks_the_streak() -> None:
    # 4 échecs, un succès, 4 échecs : jamais 5 consécutifs.
    attacks, cleared = detect_brute_force(
        {"ip": make_auth_events("FFFFSFFFF")}, threshold=5
    )

    assert attacks == []
    assert cleared == ["ip"]  # clause else du while : cycle complet


def test_slow_failures_are_outside_the_window() -> None:
    events = make_auth_events("FFFFFF", step=90)

    attacks, cleared = detect_brute_force({"ip": events}, 5, window=120)

    assert attacks == []
    assert cleared == ["ip"]


def test_too_few_events_are_skipped() -> None:
    attacks, cleared = detect_brute_force(
        {"ip": make_auth_events("FFF")}, threshold=5
    )

    assert attacks == []
    assert cleared == ["ip"]  # instruction continue


def test_events_are_sorted_before_detection() -> None:
    events = list(reversed(make_auth_events("FFFFFS")))

    attacks, _ = detect_brute_force({"ip": events}, threshold=5)

    assert attacks[0].start == START
    assert attacks[0].compromised is True


def test_each_ip_is_analysed_independently() -> None:
    history = {
        "attaquant": make_auth_events("FFFFFF"),
        "utilisateur": make_auth_events("FFSFS", user="alice"),
    }

    attacks, cleared = detect_brute_force(history, threshold=5)

    assert [attack.ip for attack in attacks] == ["attaquant"]
    assert cleared == ["utilisateur"]


@pytest.mark.parametrize(("threshold", "window"), [(0, 120), (5, 0)])
def test_invalid_parameters_raise(threshold: int, window: int) -> None:
    with pytest.raises(ValueError):
        detect_brute_force({}, threshold, window)
