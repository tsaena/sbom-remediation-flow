from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from packaging.version import Version

# Canonical ecosystem identifiers (OSV-aligned spelling). Adapters must pass
# values through normalize_ecosystem(); do not emit arbitrary casing/aliases.
ECOSYSTEM_PYPI = "PyPI"

_ECOSYSTEM_ALIASES: dict[str, str] = {
    "pypi": ECOSYSTEM_PYPI,
}


def normalize_ecosystem(raw: str) -> str:
    """Return a canonical ecosystem identifier.

    Unknown ecosystems raise ValueError so adapters cannot silently introduce
    inconsistent naming. Extend _ECOSYSTEM_ALIASES when adding ecosystems.
    """

    key = raw.strip().lower()
    try:
        return _ECOSYSTEM_ALIASES[key]
    except KeyError as exc:
        raise ValueError(f"unsupported or unnormalized ecosystem: {raw!r}") from exc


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


class FixStatus(StrEnum):
    """Normalized fix-evidence completeness for remediation reasoning."""

    KNOWN_VERSIONS = "known_versions"
    INCOMPLETE = "incomplete"
    NON_PACKAGE = "non_package"
    UNKNOWN = "unknown"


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
    """Queryable package instance: canonical ecosystem + identity + provenance."""

    ecosystem: str
    name: str
    version: str
    parsed_version: Version
    purl: str
    bom_ref: str | None
    original_name: str | None = None


@dataclass(frozen=True)
class FixEvidence:
    """Scanner-neutral fix evidence consumed by remediation."""

    status: FixStatus
    fixed_versions: tuple[str, ...] = ()
    detail: str | None = None


@dataclass(frozen=True)
class Vulnerability:
    id: str
    aliases: tuple[str, ...]
    summary: str | None
    severity: str | None
    fix: FixEvidence


@dataclass(frozen=True)
class Finding:
    package: PackageRef
    vulnerability: Vulnerability
    source: str
    source_vulnerability_id: str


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
