"""Output formatters (text, json, markdown, github annotations) with injection-safe escaping."""

from __future__ import annotations

import json

from .models import ComparisonReport, Finding, ScanReport, Severity

Report = ScanReport | ComparisonReport


def _escape_md_cell(value: str) -> str:
    """Escape Markdown table delimiters, newlines, and control characters."""
    cleaned = (
        value.replace("\r", " ")
        .replace("\n", " ")
        .replace("|", "\\|")
        .replace("`", "'")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )
    return cleaned.strip()


def _escape_gh_property(value: str) -> str:
    """Escape GitHub Actions workflow command property values."""
    return (
        value.replace("%", "%25")
        .replace("\r", "%0D")
        .replace("\n", "%0A")
        .replace(":", "%3A")
        .replace(",", "%2C")
    )


def _escape_gh_data(value: str) -> str:
    """Escape GitHub Actions workflow command message data."""
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def format_report(report: Report, fmt: str) -> str:
    """Render a ScanReport or ComparisonReport in text, json, markdown, or github format."""
    if fmt == "json":
        return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)
    if fmt == "markdown":
        return _format_markdown(report)
    if fmt == "github":
        return _format_github(report)
    return _format_text(report)


def _format_text(report: Report) -> str:
    lines: list[str] = []
    if isinstance(report, ScanReport):
        lines.append(
            f"dist-gate scan: {report.target} ({report.archive_type}, "
            f"{report.member_count} members, {report.total_uncompressed_bytes} bytes)"
        )
    else:
        lines.append(
            f"dist-gate {report.mode}: {report.left_target} -> {report.right_target}"
        )

    counts = report.counts_by_severity()
    summary = ", ".join(
        f"{sev}={counts[sev]}"
        for sev in ("critical", "high", "medium", "low", "info")
        if counts[sev] > 0
    )
    lines.append(f"Summary: {summary or '0 findings (clean)'}")

    for f in report.findings:
        loc = f.path
        if f.line is not None:
            loc = f"{loc}:{f.line}"
        prefix = f"[{f.severity.value.upper()}] {f.rule_id}"
        lines.append(f"  {prefix} {f.title} ({loc})")
        lines.append(f"    {f.message}")
        if f.evidence:
            lines.append(f"    Evidence: {f.evidence}")

    return "\n".join(lines)


def _format_markdown(report: Report) -> str:
    lines: list[str] = []
    if isinstance(report, ScanReport):
        lines.append(f"## dist-gate scan: `{_escape_md_cell(report.target)}`")
        lines.append(
            f"- Archive type: `{report.archive_type}` | Members: `{report.member_count}` | "
            f"Uncompressed: `{report.total_uncompressed_bytes}` bytes"
        )
    else:
        lines.append(
            f"## dist-gate {report.mode}: `{_escape_md_cell(report.left_target)}` -> "
            f"`{_escape_md_cell(report.right_target)}`"
        )

    counts = report.counts_by_severity()
    lines.append(
        f"- Findings: critical `{counts['critical']}`, high `{counts['high']}`, "
        f"medium `{counts['medium']}`, low `{counts['low']}`, info `{counts['info']}`"
    )
    lines.append("")

    if not report.findings:
        lines.append("No supply-chain findings detected.")
        return "\n".join(lines)

    lines.append("| Severity | Rule | Location | Finding |")
    lines.append("| --- | --- | --- | --- |")
    for f in report.findings:
        loc = _escape_md_cell(f"{f.path}:{f.line}" if f.line is not None else f.path)
        detail = _escape_md_cell(f"{f.title}: {f.message}")
        lines.append(f"| {f.severity.value.upper()} | {f.rule_id} | `{loc}` | {detail} |")
    return "\n".join(lines)


def _gh_level(severity: Severity) -> str:
    if severity in {Severity.CRITICAL, Severity.HIGH}:
        return "error"
    if severity == Severity.MEDIUM:
        return "warning"
    return "notice"


def _format_github(report: Report) -> str:
    lines: list[str] = []
    for f in report.findings:
        level = _gh_level(f.severity)
        props = [f"title={_escape_gh_property(f'{f.rule_id}: {f.title}')}"]
        if f.path:
            props.append(f"file={_escape_gh_property(f.path)}")
        if f.line is not None:
            props.append(f"line={f.line}")
        prop_str = ",".join(props)
        lines.append(f"::{level} {prop_str}::{_escape_gh_data(f.message)}")
    return "\n".join(lines)
