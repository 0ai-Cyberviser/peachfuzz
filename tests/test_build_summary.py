"""Tests for local fuzz telemetry summary generation and dashboard wiring."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "build_summary.py"


def load_builder():
    spec = importlib.util.spec_from_file_location("build_summary", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def write_json(path: Path, payload: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload), encoding="utf-8")


def test_cli_writes_required_fields_without_payloads(tmp_path: Path) -> None:
    builder = load_builder()
    reports = tmp_path / "reports"
    write_json(
        reports / "json-summary.json",
        {
            "target_name": "json",
            "iterations": 200,
            "crashes": [
                {
                    "payload_preview": "SECRET_PAYLOAD_SHOULD_NOT_LEAK",
                    "message": "endpoint must be an absolute API path",
                    "exception_type": "ValueError",
                }
            ],
        },
    )
    write_json(
        reports / "findings-summary.json",
        {"target_name": "findings", "iterations": 50, "crashes": []},
    )
    # Duplicate PeachTrace view of the json run must not be counted twice.
    write_json(
        reports / "json-peachtrace-summary.json",
        {"target_name": "json", "iterations": 200, "crashes": [{"payload_preview": "SECRET_PAYLOAD_SHOULD_NOT_LEAK"}]},
    )
    (reports / "minimized").mkdir()
    (reports / "minimized" / "json-abc.json").write_text("{}", encoding="utf-8")
    (reports / "minimized" / "json-abc.bin").write_bytes(b"abc")
    (reports / "minimized" / "graphql-def.json").write_text("{}", encoding="utf-8")
    regression = tmp_path / "tests" / "regression"
    regression.mkdir(parents=True)
    (regression / "test_json_repro.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
    (reports / "broken-summary.json").write_text("{not json", encoding="utf-8")

    output = reports / "summary.json"
    assert builder.main(["--report-dir", str(reports), "--output", str(output)]) == 0
    summary = json.loads(output.read_text(encoding="utf-8"))

    assert summary["runs"] == 250
    assert summary["crashes"] == 1
    assert summary["minimized"] == 2
    assert summary["reproducers"] == 1
    assert summary["targets"] == ["findings", "json"]
    assert summary["generated_at"].endswith("Z")
    blob = output.read_text(encoding="utf-8")
    assert "SECRET_PAYLOAD_SHOULD_NOT_LEAK" not in blob
    assert "payload_preview" not in blob
    assert "endpoint must be an absolute API path" not in blob
    assert set(summary) == {"runs", "crashes", "minimized", "reproducers", "targets", "generated_at"}


def test_missing_report_dir_still_writes_empty_summary(tmp_path: Path) -> None:
    builder = load_builder()
    output = tmp_path / "reports" / "summary.json"
    assert builder.main(["--report-dir", str(tmp_path / "reports"), "--output", str(output)]) == 0
    summary = json.loads(output.read_text(encoding="utf-8"))
    assert summary["runs"] == 0
    assert summary["crashes"] == 0
    assert summary["minimized"] == 0
    assert summary["reproducers"] == 0
    assert summary["targets"] == []
    assert "generated_at" in summary


def test_dashboard_and_readme_document_repo_root_preview() -> None:
    dashboard = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "async function loadTelemetry()" in dashboard
    assert "fetch('/reports/summary.json'" in dashboard or 'fetch("/reports/summary.json"' in dashboard
    assert "loadTelemetry();" in dashboard
    assert "python scripts/build_summary.py --report-dir reports --output reports/summary.json" in readme
    assert "python -m http.server" in readme
    assert "/docs/" in readme
