from __future__ import annotations

from pathlib import Path

from packaging.version import Version

from sbom_remediation.models import (
    Finding,
    PackageRef,
    PypiRangeEvidence,
    Vulnerability,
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
) -> PackageRef:
    return PackageRef(
        ecosystem="PyPI",
        name=name,
        version=version,
        parsed_version=Version(version),
        purl=purl or f"pkg:pypi/{name}@{version}",
        bom_ref=bom_ref,
    )


def coverable_vuln(vuln_id: str, fixed: str, summary: str | None = None) -> Vulnerability:
    return Vulnerability(
        id=vuln_id,
        aliases=(),
        summary=summary,
        severity=None,
        pypi_ecosystem_ranges=(
            PypiRangeEvidence(
                fixed_versions=(fixed,),
                unbounded=False,
                last_affected_without_fixed=False,
                unparseable_fixed=False,
            ),
        ),
        has_non_ecosystem_fix=False,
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
            pypi_ecosystem_ranges=(),
            has_non_ecosystem_fix=True,
        )
    if unbounded:
        return Vulnerability(
            id=vuln_id,
            aliases=(),
            summary=None,
            severity=None,
            pypi_ecosystem_ranges=(
                PypiRangeEvidence(
                    fixed_versions=(fixed or "2.5",),
                    unbounded=True,
                    last_affected_without_fixed=False,
                    unparseable_fixed=False,
                ),
            ),
            has_non_ecosystem_fix=False,
        )
    return Vulnerability(
        id=vuln_id,
        aliases=(),
        summary=None,
        severity=None,
        pypi_ecosystem_ranges=(),
        has_non_ecosystem_fix=False,
    )


def finding(package: PackageRef, vulnerability: Vulnerability) -> Finding:
    return Finding(package=package, vulnerability=vulnerability)
