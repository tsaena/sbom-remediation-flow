from __future__ import annotations

from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version
from packageurl import PackageURL

from sbom_remediation.models import (
    ECOSYSTEM_PYPI,
    Component,
    PackageRef,
    Skip,
    SkipReason,
    normalize_ecosystem,
)


def to_package_ref(component: Component) -> PackageRef | Skip:
    """Map a component to a queryable PyPI identity, or skip it.

    Ecosystem is taken only from an explicit pkg:pypi purl. A Python-looking
    name without that purl is not treated as PyPI.
    """

    if not component.purl:
        return Skip(component=component, reason=SkipReason.MISSING_PURL)

    try:
        purl = PackageURL.from_string(component.purl)
    except ValueError:
        return Skip(component=component, reason=SkipReason.UNPARSEABLE_PURL)

    if (purl.type or "").lower() != "pypi":
        return Skip(component=component, reason=SkipReason.UNSUPPORTED_PURL_TYPE)

    if not purl.name:
        return Skip(component=component, reason=SkipReason.UNPARSEABLE_PURL)

    version_str = purl.version or component.version
    if not version_str:
        return Skip(component=component, reason=SkipReason.MISSING_VERSION)

    try:
        parsed = Version(version_str)
    except InvalidVersion:
        return Skip(component=component, reason=SkipReason.INVALID_VERSION)

    return PackageRef(
        ecosystem=normalize_ecosystem(ECOSYSTEM_PYPI),
        name=canonicalize_name(purl.name),
        version=version_str,
        parsed_version=parsed,
        purl=component.purl,
        bom_ref=component.bom_ref,
        original_name=component.name or purl.name,
    )
