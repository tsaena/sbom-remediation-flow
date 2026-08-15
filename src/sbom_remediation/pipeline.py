from __future__ import annotations

from pathlib import Path

from sbom_remediation.cyclonedx import load_sbom
from sbom_remediation.identity import to_package_ref
from sbom_remediation.models import AnalysisReport, Finding, PackageRef, Skip
from sbom_remediation.remediation import recommend
from sbom_remediation.sources import VulnerabilitySource
from sbom_remediation.validation import generate_plan


def analyze(path: str | Path, source: VulnerabilitySource) -> AnalysisReport:
    """CycloneDX JSON → PyPI packages → OSV findings → remediations → validation."""

    sbom = load_sbom(path)
    skipped: list[Skip] = []
    packages: list[PackageRef] = []
    seen: set[tuple[str, str]] = set()

    for component in sbom.components:
        result = to_package_ref(component)
        if isinstance(result, Skip):
            skipped.append(result)
            continue
        key = (result.name, result.version)
        if key in seen:
            continue
        seen.add(key)
        packages.append(result)

    vuln_map = source.find_vulnerabilities(packages) if packages else {}

    findings: list[Finding] = []
    for package in packages:
        for vulnerability in vuln_map.get(package, ()):
            findings.append(
                Finding(
                    package=package,
                    vulnerability=vulnerability,
                    source="osv",
                    source_vulnerability_id=vulnerability.id,
                )
            )

    remediations = []
    plans = []
    findings_by_package: dict[PackageRef, list[Finding]] = {}
    for finding in findings:
        findings_by_package.setdefault(finding.package, []).append(finding)

    for package in packages:
        package_findings = findings_by_package.get(package)
        if not package_findings:
            continue
        remediation = recommend(package, package_findings)
        remediations.append(remediation)
        plans.append(generate_plan(remediation))

    return AnalysisReport(
        source_path=str(path),
        components_seen=sbom.raw_component_count,
        packages_queried=len(packages),
        skipped=tuple(skipped),
        findings=tuple(findings),
        remediations=tuple(remediations),
        validation_plans=tuple(plans),
    )
