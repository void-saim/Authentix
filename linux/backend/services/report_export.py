"""Render and save a scan report as JSON or text. Never includes scanned input."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from backend.exceptions import AnalysisError, InvalidInputError

NOTE = "Scores are risk estimates, not proof."
SUPPORTED_SUFFIXES = (".json", ".txt")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _extras(report) -> tuple[str | None, list | None]:
    """Return (mode, impacts) only when the report has them set."""
    data = report.to_dict()
    return data.get("mode"), data.get("impacts")


def _checks(report) -> list[tuple[str, str]] | None:
    """Return the online check (name, status) pairs, or None when unset."""
    checks = report.to_dict().get("checks")
    if checks is None:
        return None
    return [(name, status) for name, status in checks]


def render_json(report, tool: str, input_label: str | None = None) -> str:
    """Return the report as indented JSON (tool, score, level, reasons, note)."""
    data = {
        "tool": tool,
        "score": report.score,
        "level": report.level,
        "reasons": report.reasons,
        "note": NOTE,
        "generated_at": _now(),
    }
    mode, impacts = _extras(report)
    if mode is not None:
        data["mode"] = mode
    if impacts is not None:
        data["impacts"] = impacts
    checks = _checks(report)
    if checks is not None:
        data["checks"] = [{"name": name, "status": status} for name, status in checks]
    if input_label:
        data["input"] = input_label
    return json.dumps(data, ensure_ascii=False, indent=2)


def render_text(report, tool: str, input_label: str | None = None) -> str:
    """Return the report as plain text."""
    lines = ["Authentix report", f"Tool: {tool}"]
    if input_label:
        lines.append(f"Input: {input_label}")
    lines.append(f"Result: {report.level} ({report.score}/100)")
    mode, impacts = _extras(report)
    if mode is not None:
        lines.append(f"Mode: {mode}")
    lines.append("Reasons:")
    reasons = report.reasons
    if reasons:
        for index, reason in enumerate(reasons):
            impact = impacts[index] if impacts is not None else None
            tag = f" (+{impact} pts)" if impact is not None else ""
            lines.append(f"- {reason}{tag}")
    else:
        lines.append("- None")
    checks = _checks(report)
    if checks is not None:
        lines.append("Checks:")
        lines.extend(f"- {name}: {status}" for name, status in checks)
    lines.append("")
    lines.append(NOTE)
    return "\n".join(lines) + "\n"


def export_report(path, report, tool: str) -> None:
    """Write the report to ``path``; the suffix (.json or .txt) picks the format."""
    target = Path(path)
    suffix = target.suffix.lower()
    if suffix not in SUPPORTED_SUFFIXES:
        raise InvalidInputError("Choose a .json or .txt file name.")
    text = render_json(report, tool) if suffix == ".json" else render_text(report, tool)
    try:
        target.write_text(text, encoding="utf-8")
    except OSError:
        raise AnalysisError("The report could not be saved.") from None
