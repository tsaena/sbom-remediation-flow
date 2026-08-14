from __future__ import annotations

from sbom_remediation.models import Remediation, RemediationStatus, ValidationPlan, ValidationStep


def generate_plan(remediation: Remediation) -> ValidationPlan:
    """Advisory PyPI steps. Nothing here is executed."""

    package = remediation.package
    candidate = remediation.recommended_fixed_version_candidate
    unresolved_ids = ", ".join(
        finding.vulnerability.id for finding in remediation.unresolved_findings
    )

    steps: list[ValidationStep] = []
    if candidate and remediation.status is RemediationStatus.UPGRADE_AVAILABLE:
        steps.extend(
            [
                ValidationStep(
                    kind="pin_lockfile",
                    description=(
                        f"Update the pin for {package.name} from {package.version} to "
                        f"{candidate} in the project's lockfile or requirements. "
                        "Advisory only; this tool does not edit files."
                    ),
                ),
                ValidationStep(
                    kind="install",
                    description="Install the candidate version in a clean environment.",
                    command=f"pip install '{package.name}=={candidate}'",
                ),
                ValidationStep(
                    kind="import_smoke",
                    description="Import the distribution to catch obvious install breakage.",
                    command=f"python -c \"import {package.name.replace('-', '_')}\"",
                ),
                ValidationStep(
                    kind="test_suite",
                    description="Run the project's test suite against the candidate.",
                    command="pytest",
                ),
            ]
        )
        if unresolved_ids:
            steps.append(
                ValidationStep(
                    kind="review_unresolved",
                    description=(
                        f"The candidate does not cover every finding. Review unresolved "
                        f"IDs before treating this package as done: {unresolved_ids}."
                    ),
                )
            )
    else:
        steps.append(
            ValidationStep(
                kind="review",
                description=(
                    "No version candidate is available. Review the findings and "
                    "upstream advisories; do not assume an upgrade target."
                ),
            )
        )

    steps.append(
        ValidationStep(
            kind="rerun_analysis",
            description=(
                "After changing pins, generate a new CycloneDX SBOM and re-run this "
                "tool. Remaining unresolved findings will still appear."
            ),
            command="sbom-remediate path/to/new-sbom.json",
        )
    )
    return ValidationPlan(package=package, steps=tuple(steps))
