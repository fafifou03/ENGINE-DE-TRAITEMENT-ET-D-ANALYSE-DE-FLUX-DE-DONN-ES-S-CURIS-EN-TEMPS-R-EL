"""Tests du module 4 : audit via globals() / locals()."""

import json
from pathlib import Path

from log_engine.audit import (
    MASK,
    build_audit_report,
    describe_value,
    export_audit_report,
    inspect_scope,
    kind_of,
)

MODULE_CONSTANT = 42


def _names(entries: list[dict[str, object]]) -> list[object]:
    return [entry["nom"] for entry in entries]


def test_inspect_scope_groups_by_kind() -> None:
    scope = {
        "__name__": "ignoré",
        "json": json,
        "Path": Path,
        "helper": _names,
        "compteur": 3,
    }

    report = inspect_scope(scope)

    assert _names(report["modules"]) == ["json"]
    assert _names(report["classes"]) == ["Path"]
    assert _names(report["fonctions"]) == ["helper"]
    assert report["variables"] == [
        {
            "nom": "compteur",
            "type": "int",
            "taille_octets": report["variables"][0]["taille_octets"],
            "apercu": "3",
        }
    ]


def test_sensitive_values_are_masked() -> None:
    report = inspect_scope({"api_token": "s3cr3t", "db_password": "azerty"})

    assert [entry["apercu"] for entry in report["variables"]] == [MASK, MASK]
    assert "s3cr3t" not in json.dumps(report)


def test_describe_value_never_dumps_big_objects() -> None:
    assert describe_value(list(range(10_000))) == "10000 élément(s)"
    assert describe_value("x" * 500).endswith("...")
    assert kind_of(len) == "fonctions"


def test_report_captures_caller_scopes() -> None:
    seuil = 5
    adresses = {"10.0.0.1", "10.0.0.2"}

    report = build_audit_report(locals(), globals())

    local_names = _names(report["portee_locale"]["variables"])
    assert local_names == ["adresses", "seuil"]
    global_scope = report["portee_globale"]
    assert "MODULE_CONSTANT" in _names(global_scope["variables"])
    assert "build_audit_report" in _names(global_scope["fonctions"])
    assert report["resume"]["variables_locales"] == 2
    assert "log_engine.audit" in report["modules_du_moteur"]


def test_report_defaults_to_the_audit_module_itself() -> None:
    global_scope = build_audit_report()["portee_globale"]

    assert "MAX_PREVIEW_LENGTH" in _names(global_scope["variables"])
    assert "inspect_scope" in _names(global_scope["fonctions"])


def test_export_writes_valid_json(tmp_path: Path) -> None:
    report = build_audit_report(locals(), globals())

    path = export_audit_report(report, tmp_path / "sous" / "audit.json")

    assert path.is_file()
    assert json.loads(path.read_text(encoding="utf-8"))["resume"]
