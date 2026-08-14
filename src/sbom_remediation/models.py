from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Literal

from packaging.version import Version


class SkipReason(StrEnum):
    MISSING_PURL = "missing_purl"
    UNPARSEABLE_PURL = "unparseable_purl"
    UNSUPPORTED_PURL_TYPE = "unsupported_purl_type"
    MISSING_VERSION = "missing_version"
    INVALID_VERSION = "invalid_version"


class RemediationStatus(StrEnum):
    UPGRADE_AVAILABLE = "upgrade_available"
    NO_KNOWN_FIX = "no_known_fix"
    NON_ECOSYSTEM_FIX_ONLY = "non_ecosystem_fix_only"


@dataclass(frozen=True)
class Component:
    """SBOM-native fields. Identity is not inferred here."""

    bom_ref: str | None
    type: str | None
    name: str | None
    version: str | None
    purl: str | None
    group: str | None


@dataclass(frozen=True)
class Skip:
    component: Component
    reason: SkipReason


@dataclass(frozen=True)
class PackageRef:
    """Queryable PyPI identity derived from an explicit pkg:pypi purl."""

    ecosystem: Literal["PyPI"]
    name: str
    version: str
    parsed_version: Version
    purl: str
    bom_ref: str | None


@dataclass(frozen=True)
class PypiRangeEvidence:
    """Fix evidence from one OSV ECOSYSTEM range for this PyPI package."""

    fixed_versions: tuple[str, ...]
    unbounded: bool
    last_affected_without_fixed: bool
    unparseable_fixed: bool

    def is_coverable(self) -> bool:
        return (
            not self.unbounded
            and not self.last_affected_without_fixed
            and not self.unparseable_fixed
            and len(self.fixed_versions) > 0
        )


@dataclass(frozen=True)
class Vulnerability:
    id: str
    aliases: tuple[str, ...]
    summary: str | None
    severity: str | None
    pypi_ecosystem_ranges: tuple[PypiRangeEvidence, ...]
    has_non_ecosystem_fix: bool


@dataclass(frozen=True)
class Finding:
    package: PackageRef
    vulnerability: Vulnerability


@dataclass(frozen=True)
class Remediation:
    package: PackageRef
    findings: tuple[Finding, ...]
    status: RemediationStatus
    recommended_fixed_version_candidate: str | None
    covered_findings: tuple[Finding, ...]
    unresolved_findings: tuple[Finding, ...]
    rationale: str


@dataclass(frozen=True)
class ValidationStep:
    kind: str
    description: str
    command: str | None = None


@dataclass(frozen=True)
class ValidationPlan:
    package: PackageRef
    steps: tuple[ValidationStep, ...]


@dataclass(frozen=True)
class SbomDocument:
    bom_format: str
    spec_version: str | None
    source_path: str
    components: tuple[Component, ...]
    raw_component_count: int


@dataclass(frozen=True)
class AnalysisReport:
    source_path: str
    components_seen: int
    packages_queried: int
    skipped: tuple[Skip, ...]
    findings: tuple[Finding, ...]
    remediations: tuple[Remediation, ...]
    validation_plans: tuple[ValidationPlan, ...]
    warnings: tuple[str, ...] = ()
