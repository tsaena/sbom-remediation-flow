from __future__ import annotations

from pathlib import Path

from packaging.version import Version

from sbom_remediation.models import (
    ECOSYSTEM_PYPI,
    Finding,
    FixEvidence,
    FixStatus,
    PackageRef,
    Vulnerability,
    normalize_ecosystem,
)

FIXTURES = Path(__file__).parent / "fixtures"
SBOMS = FIXTURES / "sboms"
OSV = FIXTURES / "osv"
GOLDEN = FIXTURES / "golden"


def package_ref(
    name: str = "demo",
    version: str = "1.0.0",
    *,
    purl: str | None = None,
    bom_ref: str | None = None,
    original_name: str | None = None,
) -> PackageRef:
    return PackageRef(
        ecosystem=normalize_ecosystem(ECOSYSTEM_PYPI),
        name=name,
        version=version,
        parsed_version=Version(version),
        purl=purl or f"pkg:pypi/{name}@{version}",
        bom_ref=bom_ref,
        original_name=original_name or name,
    )


def coverable_vuln(vuln_id: str, fixed: str, summary: str | None = None) -> Vulnerability:
    return Vulnerability(
        id=vuln_id,
        aliases=(),
        summary=summary,
        severity=None,
        fix=FixEvidence(
            status=FixStatus.KNOWN_VERSIONS,
            fixed_versions=(fixed,),
        ),
    )


def uncoverable_vuln(
    vuln_id: str,
    *,
    git_only: bool = False,
    unbounded: bool = False,
    fixed: str | None = None,
) -> Vulnerability:
    if git_only:
        return Vulnerability(
            id=vuln_id,
            aliases=(),
            summary=None,
            severity=None,
            fix=FixEvidence(status=FixStatus.NON_PACKAGE, detail="non_ecosystem_fix"),
        )
    if unbounded:
        return Vulnerability(
            id=vuln_id,
            aliases=(),
            summary=None,
            severity=None,
            fix=FixEvidence(
                status=FixStatus.INCOMPLETE,
                fixed_versions=(fixed or "2.5",),
                detail="unbounded_range",
            ),
        )
    return Vulnerability(
        id=vuln_id,
        aliases=(),
        summary=None,
        severity=None,
        fix=FixEvidence(status=FixStatus.UNKNOWN),
    )


def finding(
    package: PackageRef,
    vulnerability: Vulnerability,
    *,
    source: str = "osv",
) -> Finding:
    return Finding(
        package=package,
        vulnerability=vulnerability,
        source=source,
        source_vulnerability_id=vulnerability.id,
    )
