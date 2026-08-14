from __future__ import annotations

import json
from dataclasses import fields, is_dataclass
from enum import StrEnum
from typing import Any

from packaging.version import Version

from sbom_remediation.models import AnalysisReport

_SKIP_TRUNCATE = 50


def to_text(report: AnalysisReport) -> str:
    lines: list[str] = [
        f"SBOM: {report.source_path}",
        f"Components seen: {report.components_seen}",
        f"Packages queried: {report.packages_queried}",
        f"Skipped: {len(report.skipped)}",
        f"Findings: {len(report.findings)}",
        "",
        "Findings",
        "========",
    ]
    if not report.findings:
        lines.append("(none)")
    else:
        current_key = None
        for finding in report.findings:
            key = (finding.package.name, finding.package.version)
            if key != current_key:
                current_key = key
                pkg = finding.package
                lines.append(f"{pkg.name} {pkg.version} ({pkg.purl})")
            summary = finding.vulnerability.summary or ""
            extra = f" — {summary}" if summary else ""
            lines.append(f"  - {finding.vulnerability.id}{extra}")

    lines.extend(["", "Remediations", "============"])
    if not report.remediations:
        lines.append("(none)")
    for rem in report.remediations:
        pkg = rem.package
        lines.append(f"{pkg.name} {pkg.version}")
        lines.append(f"  Status: {rem.status}")
        candidate = rem.recommended_fixed_version_candidate or "(none)"
        lines.append(f"  Candidate: {candidate}")
        lines.append(f"  Covered: {_ids(rem.covered_findings)}")
        lines.append(f"  Unresolved: {_ids(rem.unresolved_findings)}")
        lines.append(f"  Rationale: {rem.rationale}")

    lines.extend(
        [
            "",
            "Validation (advisory; not executed)",
            "===================================",
        ]
    )
    if not report.validation_plans:
        lines.append("(none)")
    for plan in report.validation_plans:
        pkg = plan.package
        lines.append(f"{pkg.name} {pkg.version}")
        for step in plan.steps:
            lines.append(f"  [{step.kind}] {step.description}")
            if step.command:
                lines.append(f"    command: {step.command}")

    lines.extend(["", "Skipped", "======="])
    if not report.skipped:
        lines.append("(none)")
    visible = report.skipped[:_SKIP_TRUNCATE]
    for skip in visible:
        label = skip.component.name or skip.component.purl or "(unnamed)"
        version = skip.component.version or ""
        suffix = f" {version}" if version else ""
        lines.append(f"{label}{suffix}: {skip.reason}")
    hidden = len(report.skipped) - len(visible)
    if hidden:
        lines.append(f"... {hidden} more skipped components omitted")

    if report.warnings:
        lines.extend(["", "Warnings", "========"])
        lines.extend(report.warnings)

    return "\n".join(lines) + "\n"


def to_json(report: AnalysisReport) -> str:
    return json.dumps(_jsonable(report), indent=2) + "\n"


def _ids(findings: tuple) -> str:
    if not findings:
        return "(none)"
    return ", ".join(finding.vulnerability.id for finding in findings)


def _jsonable(value: Any) -> Any:
    if isinstance(value, Version):
        return str(value)
    if isinstance(value, StrEnum):
        return str(value)
    if is_dataclass(value) and not isinstance(value, type):
        return {field.name: _jsonable(getattr(value, field.name)) for field in fields(value)}
    if isinstance(value, tuple):
        return [_jsonable(item) for item in value]
    return value
