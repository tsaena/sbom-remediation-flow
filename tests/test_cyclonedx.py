import json

import pytest

from sbom_remediation.cyclonedx import load_sbom
from sbom_remediation.exceptions import InvalidSbomError

from tests.helpers import SBOMS


def test_load_pypi_only_counts_components() -> None:
    sbom = load_sbom(SBOMS / "pypi-only.json")
    assert sbom.bom_format == "CycloneDX"
    assert sbom.spec_version == "1.5"
    assert sbom.raw_component_count == 2
    assert [c.name for c in sbom.components] == ["jinja2", "Django"]


def test_invalid_json_raises() -> None:
    with pytest.raises(InvalidSbomError, match="valid JSON"):
        load_sbom(__file__)


def test_non_cyclonedx_raises(tmp_path) -> None:
    path = tmp_path / "not-cdx.json"
    path.write_text(json.dumps({"bomFormat": "SPDX"}))
    with pytest.raises(InvalidSbomError, match="CycloneDX"):
        load_sbom(path)
