import json
from pathlib import Path

import jsonschema
import pytest

from ip_reputation import cli

SCHEMA = Path(__file__).resolve().parents[4] / "schemas" / "ip-reputation.schema.json"


@pytest.fixture(autouse=True)
def no_keys(monkeypatch):
    for name in ("ABUSEIPDB_API_KEY", "THREATFOX_AUTH_KEY", "OTX_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("IPREP_MODE", "personal_lab")


def test_json_output_conforms_to_shared_schema(monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["ip-reputation", "8.8.8.8", "--format", "json"])
    assert cli.main() == 0
    document = json.loads(capsys.readouterr().out)
    jsonschema.validate(document, json.loads(SCHEMA.read_text(encoding="utf-8")))


def test_private_ip_returns_exit_code_2(monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["ip-reputation", "10.0.0.1"])
    assert cli.main() == 2
    assert "No provider request was made" in capsys.readouterr().err


def test_corporate_mode_is_blocked(monkeypatch):
    monkeypatch.setenv("IPREP_MODE", "corporate")
    monkeypatch.setattr("sys.argv", ["ip-reputation", "8.8.8.8"])
    assert cli.main() == 2


def test_unwritable_output_path_returns_exit_code_2(monkeypatch, tmp_path, capsys):
    target = tmp_path / "missing-dir" / "out.json"
    monkeypatch.setattr("sys.argv", ["ip-reputation", "8.8.8.8", "--format", "json", "--output", str(target)])
    assert cli.main() == 2
    assert "Output error" in capsys.readouterr().err


def test_csv_output_has_one_row_per_provider(monkeypatch, tmp_path):
    out = tmp_path / "r.csv"
    monkeypatch.setattr("sys.argv", ["ip-reputation", "8.8.8.8", "--format", "csv", "--output", str(out)])
    assert cli.main() == 0
    assert len(out.read_text(encoding="utf-8").strip().splitlines()) == 4  # header + 3 providers
