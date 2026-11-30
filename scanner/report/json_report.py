"""
JSON report generator.
Machine-readable output for integration with other tools.
"""

import json
from pathlib import Path
from typing import Any

from scanner.report.common import prepare_report_data


def write_json_report(results: dict, output_path: Path) -> None:
    """Write audit-ready scan results as JSON."""
    clean_results = prepare_report_data(results, output_path)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(clean_results, f, indent=2, default=str)


def sanitize_for_json(obj: Any) -> Any:
    """Recursively convert objects to JSON-serializable types."""
    if isinstance(obj, (str, int, float, bool, type(None))):
        return obj
    elif isinstance(obj, dict):
        return {k: sanitize_for_json(v) for k, v in obj.items()}
    elif isinstance(obj, (list, tuple, set)):
        return [sanitize_for_json(v) for v in obj]
    elif hasattr(obj, "__dict__"):
        return sanitize_for_json(obj.__dict__)
    else:
        return str(obj)