from __future__ import annotations

from collections.abc import Sequence

from packaging.version import Version

from sbom_remediation.models import (
    Finding,
    PackageRef,
    Remediation,
    RemediationStatus,
    Vulnerability,
)


def is_coverable(vulnerability: Vulnerability) -> bool:
    ranges = vulnerability.pypi_ecosystem_ranges
    if not ranges:
        return False
    return all(rng.is_coverable() for rng in ranges)


def fix_floor(vulnerability: Vulnerability) -> Version | None:
    if not is_coverable(vulnerability):
        return None
    versions = [
        Version(fixed)
        for rng in vulnerability.pypi_ecosystem_ranges
        for fixed in rng.fixed_versions
    ]
    return max(versions)


def recommend(package: PackageRef, findings: Sequence[Finding]) -> Remediation:
    """One package-local candidate from listed PyPI fixed events, with uncertainty preserved."""

    ordered = tuple(findings)
    coverable: list[tuple[Finding, Version]] = []
    unresolved: list[Finding] = []
    for finding in ordered:
        floor = fix_floor(finding.vulnerability)
        if floor is None:
            unresolved.append(finding)
        else:
            coverable.append((finding, floor))

    if coverable:
        candidate_version = max(floor for _, floor in coverable)
        candidate = str(candidate_version)
        covered = tuple(
            finding for finding, floor in coverable if candidate_version >= floor
        )
        status = RemediationStatus.UPGRADE_AVAILABLE
    else:
        candidate = None
        covered = ()
        if any(finding.vulnerability.has_non_ecosystem_fix for finding in ordered):
            status = RemediationStatus.NON_ECOSYSTEM_FIX_ONLY
        else:
            status = RemediationStatus.NO_KNOWN_FIX

    return Remediation(
        package=package,
        findings=ordered,
        status=status,
        recommended_fixed_version_candidate=candidate,
        covered_findings=covered,
        unresolved_findings=tuple(unresolved),
        rationale=_rationale(status, candidate, covered, tuple(unresolved)),
    )


def _ids(findings: Sequence[Finding]) -> str:
    return ", ".join(finding.vulnerability.id for finding in findings)


def _rationale(
    status: RemediationStatus,
    candidate: str | None,
    covered: tuple[Finding, ...],
    unresolved: tuple[Finding, ...],
) -> str:
    if status is RemediationStatus.UPGRADE_AVAILABLE and candidate is not None:
        parts = [
            f"{candidate} is a recommended_fixed_version_candidate based on listed "
            f"PyPI fixed events for: {_ids(covered)}.",
            "This is not a verified unaffected version; V0 does not re-query OSV "
            "at the candidate.",
        ]
        if unresolved:
            parts.append(f"Unresolved findings remain: {_ids(unresolved)}.")
        return " ".join(parts)

    if status is RemediationStatus.NON_ECOSYSTEM_FIX_ONLY:
        return (
            "No coverable PyPI ecosystem fixed events were found; at least one "
            "finding has only non-ecosystem (for example git) fix evidence. "
            "No package version candidate is recommended."
        )

    return (
        "No known PyPI ecosystem or non-ecosystem fix evidence was found for "
        "these findings. No package version candidate is recommended."
    )
