from sbom_remediation.cyclonedx import load_sbom
from sbom_remediation.identity import to_package_ref
from sbom_remediation.models import PackageRef, Skip, SkipReason

from tests.helpers import SBOMS


def _classify(name: str) -> tuple[list[PackageRef], list[Skip]]:
    sbom = load_sbom(SBOMS / name)
    packages: list[PackageRef] = []
    skipped: list[Skip] = []
    for component in sbom.components:
        result = to_package_ref(component)
        if isinstance(result, Skip):
            skipped.append(result)
        else:
            packages.append(result)
    return packages, skipped


def test_pypi_purl_normalizes_pep503_name() -> None:
    packages, skipped = _classify("pypi-only.json")
    assert skipped == []
    names = {pkg.name: pkg for pkg in packages}
    assert "jinja2" in names
    assert names["django"].name == "django"
    assert names["django"].version == "4.2.0"
    assert names["django"].purl == "pkg:pypi/Django@4.2.0"
    assert names["django"].original_name == "Django"
    assert names["django"].ecosystem == "PyPI"


def test_missing_purl_is_skipped() -> None:
    packages, skipped = _classify("missing-purl.json")
    assert packages == []
    assert [s.reason for s in skipped] == [SkipReason.MISSING_PURL]


def test_name_only_requests_is_not_treated_as_pypi() -> None:
    packages, skipped = _classify("name-only-requests.json")
    assert packages == []
    assert skipped[0].component.name == "requests"
    assert skipped[0].reason == SkipReason.MISSING_PURL


def test_non_pypi_purl_is_skipped() -> None:
    packages, skipped = _classify("mixed-ecosystem.json")
    assert [pkg.name for pkg in packages] == ["jinja2"]
    assert skipped[0].reason == SkipReason.UNSUPPORTED_PURL_TYPE
    assert skipped[0].component.name == "lodash"


def test_missing_version_is_skipped() -> None:
    packages, skipped = _classify("missing-version.json")
    assert packages == []
    assert skipped[0].reason == SkipReason.MISSING_VERSION


def test_invalid_version_is_skipped() -> None:
    from sbom_remediation.models import Component

    component = Component(
        bom_ref=None,
        type="library",
        name="demo",
        version="not-a-version",
        purl="pkg:pypi/demo@not-a-version",
        group=None,
    )
    result = to_package_ref(component)
    assert isinstance(result, Skip)
    assert result.reason == SkipReason.INVALID_VERSION


def test_unparseable_purl_is_skipped() -> None:
    from sbom_remediation.models import Component

    component = Component(
        bom_ref=None,
        type="library",
        name="demo",
        version="1.0.0",
        purl="not-a-purl",
        group=None,
    )
    result = to_package_ref(component)
    assert isinstance(result, Skip)
    assert result.reason == SkipReason.UNPARSEABLE_PURL


def test_nested_components_are_flattened() -> None:
    packages, skipped = _classify("nested.json")
    assert skipped == []
    assert {pkg.name for pkg in packages} == {"outer", "inner"}


def test_empty_components_skips_metadata_without_pypi_purl() -> None:
    packages, skipped = _classify("empty-components.json")
    assert packages == []
    assert skipped[0].reason == SkipReason.MISSING_PURL
    assert skipped[0].component.name == "my-app"
