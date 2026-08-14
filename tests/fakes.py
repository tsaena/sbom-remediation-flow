from __future__ import annotations

from collections.abc import Mapping, Sequence

from sbom_remediation.models import PackageRef, Vulnerability


class FakeVulnerabilitySource:
    def __init__(self, mapping: Mapping[tuple[str, str], Sequence[Vulnerability]]) -> None:
        self._mapping = dict(mapping)
        self.queried: list[PackageRef] = []

    def find_vulnerabilities(
        self, packages: Sequence[PackageRef]
    ) -> dict[PackageRef, tuple[Vulnerability, ...]]:
        results: dict[PackageRef, tuple[Vulnerability, ...]] = {}
        for package in packages:
            self.queried.append(package)
            results[package] = tuple(self._mapping.get((package.name, package.version), ()))
        return results
