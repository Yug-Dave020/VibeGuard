"""Minimal benchmark evaluation harness placeholder."""

from __future__ import annotations

import json
from pathlib import Path

from shared.schemas.finding import ScanReport


def load_manifest(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def main() -> None:
    manifest_path = Path(__file__).resolve().parent.parent / "datasets" / "sample_manifest.json"
    manifest = load_manifest(manifest_path)
    sample_report = ScanReport(target="https://example.invalid/demo-app")
    print(
        f"Loaded eval dataset v{manifest['dataset_version']} "
        f"({len(manifest['cases'])} cases); schema ready for scan_id={sample_report.scan_id}"
    )


if __name__ == "__main__":
    main()
