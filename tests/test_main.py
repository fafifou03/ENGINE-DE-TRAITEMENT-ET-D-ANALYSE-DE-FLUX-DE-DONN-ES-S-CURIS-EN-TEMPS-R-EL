"""Tests de bout en bout : simulateur + main.py."""

import json
from pathlib import Path

import pytest

from log_engine.simulator import simulate_log_lines, write_dataset
from main import main


@pytest.fixture
def dataset(tmp_path: Path) -> list[Path]:
    """Jeu de données simulé, identique à celui du dossier data/."""
    return write_dataset(tmp_path / "data", lines_per_file=3000)


# --- Simulateur ----------------------------------------------------------
def test_simulator_is_reproducible() -> None:
    assert list(simulate_log_lines(200, seed=7)) == list(
        simulate_log_lines(200, seed=7)
    )
    assert list(simulate_log_lines(200, seed=7)) != list(
        simulate_log_lines(200, seed=8)
    )


def test_simulator_yields_exactly_count_lines() -> None:
    assert sum(1 for _ in simulate_log_lines(1234)) == 1234


def test_simulator_rejects_unknown_scenario() -> None:
    with pytest.raises(ValueError):
        next(simulate_log_lines(10, scenarios=["inexistant"]))


# --- Pipeline complet ----------------------------------------------------
def test_main_detects_the_scripted_attacks(
    dataset: list[Path],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    report_dir = tmp_path / "reports"

    code = main([*map(str, dataset), "--report-dir", str(report_dir)])

    assert code == 0
    output = capsys.readouterr().out
    assert "ALERTES DE SÉCURITÉ" in output

    report = json.loads(
        (report_dir / "rapport_securite.json").read_text(encoding="utf-8")
    )
    alerts = {(alert["rule"], alert["target"]): alert["severity"]
              for alert in report["alertes"]}
    # Les deux attaques par force brute scriptées sont retrouvées...
    assert alerts[("force_brute", "203.0.113.45")] == "ERROR"
    assert alerts[("force_brute", "198.51.100.23")] == "CRITICAL"
    # ... ainsi que le balayage et le rebond interne.
    assert ("rafale_erreurs", "203.0.113.99") in alerts
    assert ("ports_sensibles", "198.51.100.23") in alerts
    # Les utilisateurs légitimes ne déclenchent rien.
    assert {target for rule, target in alerts if rule == "force_brute"} == {
        "203.0.113.45", "198.51.100.23",
    }
    comparison = report["comparaison_liste_noire"]
    assert comparison["blacklistees_actives"] == [
        "203.0.113.45", "203.0.113.99",
    ]
    assert (report_dir / "rapport_audit.json").is_file()


def test_main_with_simulated_stream_only(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code = main(["--simulate", "500", "--report-dir", str(tmp_path)])

    assert code == 0
    assert "Lignes lues       : 500" in capsys.readouterr().out


def test_preview_respects_ignored_ip(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source = tmp_path / "input.log"
    source.write_text("".join(
        f"2026-01-01T10:00:00 | INFO | {ip}:80/TCP | alice | test\n"
        for ip in ("192.0.2.1", "192.0.2.2")
    ), encoding="utf-8")
    assert main([str(source), "--preview", "1", "--ignore-ip", "192.0.2.1",
                 "--report-dir", str(tmp_path)]) == 0
    output = capsys.readouterr().out
    assert "192.0.2.2:80" in output
    assert "192.0.2.1:80" not in output


def test_main_ignore_ip_filter(
    dataset: list[Path], tmp_path: Path
) -> None:
    code = main(
        [
            str(dataset[0]),
            "--ignore-ip", "203.0.113.45",
            "--report-dir", str(tmp_path),
        ]
    )

    report = json.loads(
        (tmp_path / "rapport_securite.json").read_text(encoding="utf-8")
    )
    assert code == 0
    assert "203.0.113.45" not in report["ip_actives"]
    assert report["alertes"] == []


def test_main_fails_cleanly_without_readable_source(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code = main([str(tmp_path / "absent.log"), "--report-dir", str(tmp_path)])

    assert code == 1
    assert "aucune ligne" in capsys.readouterr().err


def test_default_menu_can_quit_without_running_analysis(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    answers = iter(["incorrect", "0"])
    monkeypatch.setattr("builtins.input", lambda prompt: next(answers))
    assert main([]) == 0
    output = capsys.readouterr().out
    assert "Choisissez un numéro" in output
    assert "FLUX TRAITÉ" not in output


def test_menu_isolates_actions_and_exports_on_request(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str]
) -> None:
    def select(*answers: str) -> str:
        choices = iter(answers)
        monkeypatch.setattr("builtins.input", lambda prompt: next(choices))
        assert main(["--menu", "--report-dir", str(tmp_path)]) == 0
        return capsys.readouterr().out

    output = select("2", "1", "0", "3", "1", "2", "0", "0")
    assert "Tuple de connexion" in output
    assert "Rejet : adresse IP invalide" in output
    assert "PREMIERS ENREGISTREMENTS" in output
    assert "ALERTES DE SÉCURITÉ" not in output
    assert not list(tmp_path.iterdir())

    output = select("3", "4", "", "0", "5", "1", "0", "0", "0")
    assert "ALERTES DE SÉCURITÉ (4)" in output
    assert "ALERTES DE SÉCURITÉ (6)" in output
    assert not list(tmp_path.iterdir())

    output = select("5", "3", "0", "0")
    assert "RAPPORTS EXPORTÉS" in output
    assert "FLUX TRAITÉ" not in output
    assert (tmp_path / "rapport_securite.json").is_file()
    assert (tmp_path / "rapport_audit.json").is_file()

    output = select("1", "0")
    assert "FLUX TRAITÉ" in output
    assert "ALERTES DE SÉCURITÉ (6)" in output
