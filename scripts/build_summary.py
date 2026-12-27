"""Aggregate local fuzz reports into dashboard-safe reports/summary.json.

The summary is local-only telemetry: counts, target names, and a timestamp.
Raw crash payloads, previews, and exception messages are never copied into it.
"""
from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PUBLIC_FIELDS = ("runs", "crashes", "minimized", "reproducers", "targets", "generated_at")


def load_json(path: Path) -> dict[str, Any] | None:
    """Load a JSON object, returning None when the file is missing or invalid."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def is_run_summary(path: Path) -> bool:
    """Return True for per-target run summaries, excluding aggregate/trace duplicates."""
    name = path.name
    if name == "summary.json":
        return False
    # PeachTrace also writes <target>-summary.json with the same run, so the
    # trace-specific file would double-count iterations and crashes.
    if name.endswith("-peachtrace-summary.json"):
        return False
    return name.endswith("-summary.json")


def _as_nonneg_int(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        return 0
    return max(value, 0)


def count_minimized(report_dir: Path) -> int:
    """Count minimized crash artifacts without reading payload contents."""
    minimized_dir = report_dir / "minimized"
    if not minimized_dir.is_dir():
        return 0
    stems: set[str] = set()
    for path in minimized_dir.iterdir():
        if path.is_file() and path.suffix in {".json", ".bin"}:
            stems.add(path.stem)
    return len(stems)


def count_reproducers(report_dir: Path, reproducer_dirs: list[Path]) -> int:
    """Count generated pytest reproducers."""
    seen: set[Path] = set()
    candidates = [report_dir / "reproducers", *reproducer_dirs]
    for directory in candidates:
        if not directory.is_dir():
            continue
        for path in directory.glob("test_*.py"):
            if path.is_file():
                seen.add(path.resolve())
    return len(seen)


def build_summary(
    report_dir: Path,
    reproducer_dirs: list[Path] | None = None,
    generated_at: str | None = None,
) -> dict[str, Any]:
    """Build a public telemetry summary from local report files."""
    runs = 0
    crashes = 0
    targets: set[str] = set()

    if report_dir.is_dir():
        for path in sorted(report_dir.glob("*-summary.json")):
            if not is_run_summary(path):
                continue
            data = load_json(path)
            if data is None:
                continue
            runs += _as_nonneg_int(data.get("iterations", 0))
            crash_list = data.get("crashes", [])
            if isinstance(crash_list, list):
                crashes += len(crash_list)
            target = data.get("target_name")
            if isinstance(target, str) and target.strip():
                targets.add(target.strip())
            else:
                inferred = path.name[: -len("-summary.json")]
                if inferred:
                    targets.add(inferred)

    if reproducer_dirs is None:
        reproducer_dirs = [report_dir.parent / "tests" / "regression"]

    summary = {
        "runs": runs,
        "crashes": crashes,
        "minimized": count_minimized(report_dir),
        "reproducers": count_reproducers(report_dir, reproducer_dirs),
        "targets": sorted(targets),
        "generated_at": generated_at
        or datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
    }
    return {key: summary[key] for key in PUBLIC_FIELDS}


def write_summary(summary: dict[str, Any], output: Path) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Aggregate local fuzz reports into a dashboard-safe summary."
    )
    parser.add_argument("--report-dir", default="reports", help="Directory containing *-summary.json reports")
    parser.add_argument(
        "--output",
        default=None,
        help="Output path (default: <report-dir>/summary.json)",
    )
    parser.add_argument(
        "--reproducer-dir",
        action="append",
        default=None,
        help="Directory of generated pytest reproducers (default: tests/regression next to the report dir)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    report_dir = Path(args.report_dir)
    output = Path(args.output) if args.output else report_dir / "summary.json"
    reproducer_dirs = [Path(p) for p in args.reproducer_dir] if args.reproducer_dir else None
    summary = build_summary(report_dir, reproducer_dirs=reproducer_dirs)
    write_summary(summary, output)
    print("[+] summary updated:", output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
