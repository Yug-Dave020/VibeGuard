"""Export Pydantic v2 schemas to JSON Schema files."""

from __future__ import annotations

import json
from pathlib import Path

from shared.schemas.finding import Finding, ScanReport


def export_schemas(output_dir: Path | None = None) -> None:
    target_dir = output_dir or Path(__file__).resolve().parent
    schemas = {
        "finding.schema.json": Finding.model_json_schema(),
        "scan_report.schema.json": ScanReport.model_json_schema(),
    }
    for filename, schema in schemas.items():
        (target_dir / filename).write_text(
            json.dumps(schema, indent=2) + "\n",
            encoding="utf-8",
        )


if __name__ == "__main__":
    export_schemas()
