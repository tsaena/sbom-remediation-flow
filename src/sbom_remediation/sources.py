from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

import httpx
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version
from packageurl import PackageURL

from sbom_remediation.exceptions import VulnerabilitySourceError
from sbom_remediation.models import (
    ECOSYSTEM_PYPI,
    FixEvidence,
    FixStatus,
    PackageRef,
    Vulnerability,
)

OSV_QUERY_URL = "https://api.osv.dev/v1/query"


class VulnerabilitySource(Protocol):
    def find_vulnerabilities(
        self, packages: Sequence[PackageRef]
    ) -> Mapping[PackageRef, tuple[Vulnerability, ...]]:
        """Return non-withdrawn vulnerabilities for each package."""


class OsvSource:
    """Concrete OSV client. Sequential POST /v1/query; fails closed on HTTP errors."""

    def __init__(
        self,
        *,
        client: httpx.Client | None = None,
        query_url: str = OSV_QUERY_URL,
        timeout: float = 30.0,
    ) -> None:
        self._client = client
        self._query_url = query_url
        self._timeout = timeout

    def find_vulnerabilities(
        self, packages: Sequence[PackageRef]
    ) -> dict[PackageRef, tuple[Vulnerability, ...]]:
        owns_client = self._client is None
        client = self._client or httpx.Client(timeout=self._timeout)
        try:
            return {pkg: self._query_one(client, pkg) for pkg in packages}
        finally:
            if owns_client:
                client.close()

    def _query_one(self, client: httpx.Client, package: PackageRef) -> tuple[Vulnerability, ...]:
        payload = {
            "package": {"name": package.name, "ecosystem": ECOSYSTEM_PYPI},
            "version": package.version,
        }
        try:
            response = client.post(self._query_url, json=payload)
            response.raise_for_status()
            body = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise VulnerabilitySourceError(
                f"OSV query failed for {package.name}@{package.version}"
            ) from exc

        if not isinstance(body, dict):
            raise VulnerabilitySourceError("OSV response is not a JSON object")

        vulns: list[Vulnerability] = []
        for record in body.get("vulns") or []:
            if not isinstance(record, dict):
                continue
            parsed = vulnerability_from_osv(record, package)
            if parsed is not None:
                vulns.append(parsed)
        return tuple(vulns)


def vulnerability_from_osv(record: dict[str, Any], package: PackageRef) -> Vulnerability | None:
    """Map one OSV record for a package. Withdrawn records are dropped."""

    if record.get("withdrawn"):
        return None

    vuln_id = record.get("id")
    if not isinstance(vuln_id, str) or not vuln_id:
        return None

    aliases = tuple(
        alias for alias in (record.get("aliases") or []) if isinstance(alias, str)
    )
    summary = record.get("summary")
    if not isinstance(summary, str):
        summary = None

    return Vulnerability(
        id=vuln_id,
        aliases=aliases,
        summary=summary,
        severity=_severity(record),
        fix=_fix_evidence_from_osv(record, package),
    )


def _severity(record: dict[str, Any]) -> str | None:
    for item in record.get("severity") or []:
        if not isinstance(item, dict):
            continue
        score = item.get("score")
        if isinstance(score, str) and score:
            kind = item.get("type")
            if isinstance(kind, str) and kind:
                return f"{kind}:{score}"
            return score
    for affected in record.get("affected") or []:
        if not isinstance(affected, dict):
            continue
        eco = affected.get("ecosystem_specific")
        if isinstance(eco, dict):
            sev = eco.get("severity")
            if isinstance(sev, str) and sev:
                return sev
    return None


def _matches_pypi_package(pkg: dict[str, Any], package: PackageRef) -> bool:
    ecosystem = pkg.get("ecosystem")
    if ecosystem is not None and ecosystem != ECOSYSTEM_PYPI:
        return False

    name = pkg.get("name")
    if isinstance(name, str) and name:
        if canonicalize_name(name) == package.name:
            return True

    purl = pkg.get("purl")
    if isinstance(purl, str) and purl:
        try:
            parsed = PackageURL.from_string(purl)
        except ValueError:
            return False
        if (parsed.type or "").lower() != "pypi":
            return False
        if parsed.name and canonicalize_name(parsed.name) == package.name:
            return True
    return False


@dataclass(frozen=True)
class _PypiRangeEvidence:
    """OSV ECOSYSTEM-range parse result. Adapter-private; not part of domain model."""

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


def _fix_evidence_from_osv(record: dict[str, Any], package: PackageRef) -> FixEvidence:
    ranges, has_non_ecosystem_fix = _pypi_evidence(record, package)
    return _to_fix_evidence(ranges, has_non_ecosystem_fix)


def _to_fix_evidence(
    ranges: tuple[_PypiRangeEvidence, ...], has_non_ecosystem_fix: bool
) -> FixEvidence:
    if ranges:
        if all(rng.is_coverable() for rng in ranges):
            fixed_versions = tuple(
                fixed for rng in ranges for fixed in rng.fixed_versions
            )
            return FixEvidence(
                status=FixStatus.KNOWN_VERSIONS,
                fixed_versions=fixed_versions,
            )
        details: list[str] = []
        if any(rng.unbounded for rng in ranges):
            details.append("unbounded_range")
        if any(rng.last_affected_without_fixed for rng in ranges):
            details.append("last_affected_without_fixed")
        if any(rng.unparseable_fixed for rng in ranges):
            details.append("unparseable_fixed")
        if not details:
            details.append("incomplete_range")
        return FixEvidence(
            status=FixStatus.INCOMPLETE,
            fixed_versions=tuple(fixed for rng in ranges for fixed in rng.fixed_versions),
            detail=",".join(details),
        )
    if has_non_ecosystem_fix:
        return FixEvidence(status=FixStatus.NON_PACKAGE, detail="non_ecosystem_fix")
    return FixEvidence(status=FixStatus.UNKNOWN)


def _pypi_evidence(
    record: dict[str, Any], package: PackageRef
) -> tuple[tuple[_PypiRangeEvidence, ...], bool]:
    ranges: list[_PypiRangeEvidence] = []
    has_non_ecosystem_fix = False

    for affected in record.get("affected") or []:
        if not isinstance(affected, dict):
            continue
        pkg = affected.get("package")
        if not isinstance(pkg, dict):
            pkg = {}
        matches = _matches_pypi_package(pkg, package)

        for rng in affected.get("ranges") or []:
            if not isinstance(rng, dict):
                continue
            rtype = rng.get("type")
            events = rng.get("events") or []
            if rtype == "GIT":
                if matches and _events_have_fixed(events):
                    has_non_ecosystem_fix = True
                continue
            if rtype != "ECOSYSTEM":
                continue
            if not matches:
                continue
            ranges.append(_parse_ecosystem_range(events))

    return tuple(ranges), has_non_ecosystem_fix


def _events_have_fixed(events: Any) -> bool:
    if not isinstance(events, list):
        return False
    return any(isinstance(event, dict) and "fixed" in event for event in events)


def _parse_ecosystem_range(events: Any) -> _PypiRangeEvidence:
    if not isinstance(events, list):
        events = []

    open_window = False
    window_closed_by_fixed = False
    fixed_versions: list[str] = []
    unbounded = False
    last_affected_without_fixed = False
    unparseable_fixed = False

    for event in events:
        if not isinstance(event, dict):
            continue
        if "introduced" in event:
            if open_window and not window_closed_by_fixed:
                unbounded = True
            open_window = True
            window_closed_by_fixed = False
        if "fixed" in event:
            raw = str(event["fixed"])
            try:
                Version(raw)
            except InvalidVersion:
                unparseable_fixed = True
            else:
                fixed_versions.append(raw)
                window_closed_by_fixed = True
            open_window = False
        if "last_affected" in event:
            if open_window and not window_closed_by_fixed:
                last_affected_without_fixed = True
            open_window = False

    if open_window and not window_closed_by_fixed:
        unbounded = True

    return _PypiRangeEvidence(
        fixed_versions=tuple(fixed_versions),
        unbounded=unbounded,
        last_affected_without_fixed=last_affected_without_fixed,
        unparseable_fixed=unparseable_fixed,
    )
