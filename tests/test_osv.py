import json

import httpx
import pytest

from sbom_remediation.exceptions import VulnerabilitySourceError
from sbom_remediation.sources import OsvSource, vulnerability_from_osv

from tests.helpers import OSV, package_ref


def test_recorded_jinja2_payload_maps_coverable_fixes() -> None:
    payload = json.loads((OSV / "jinja2-3.1.4-query.json").read_text())
    package = package_ref("jinja2", "3.1.4")
    mapped = [vulnerability_from_osv(record, package) for record in payload["vulns"]]
    assert all(item is not None for item in mapped)
    assert mapped[0].id == "GHSA-cpwx-vrp4-4pq7"
    assert "CVE-2025-27516" in mapped[0].aliases
    assert mapped[0].pypi_ecosystem_ranges[0].fixed_versions == ("3.1.6",)
    assert mapped[0].pypi_ecosystem_ranges[0].is_coverable()


def test_withdrawn_record_is_dropped() -> None:
    payload = json.loads((OSV / "withdrawn.json").read_text())
    package = package_ref("demo", "1.0.0")
    assert vulnerability_from_osv(payload["vulns"][0], package) is None


def test_unbounded_range_is_not_coverable() -> None:
    payload = json.loads((OSV / "unbounded-range.json").read_text())
    package = package_ref("demo", "1.0.0")
    vuln = vulnerability_from_osv(payload["vulns"][0], package)
    assert vuln is not None
    assert vuln.pypi_ecosystem_ranges[0].unbounded is True
    assert vuln.pypi_ecosystem_ranges[0].fixed_versions == ("2.5",)
    assert not vuln.pypi_ecosystem_ranges[0].is_coverable()


def test_osv_source_uses_query_payload_and_drops_withdrawn() -> None:
    recorded = json.loads((OSV / "jinja2-3.1.4-query.json").read_text())
    withdrawn = json.loads((OSV / "withdrawn.json").read_text())
    recorded["vulns"].append(withdrawn["vulns"][0])

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        assert body["package"]["ecosystem"] == "PyPI"
        assert body["package"]["name"] == "jinja2"
        assert body["version"] == "3.1.4"
        return httpx.Response(200, json=recorded)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    source = OsvSource(client=client)
    package = package_ref("jinja2", "3.1.4")
    result = source.find_vulnerabilities([package])
    ids = [vuln.id for vuln in result[package]]
    assert "GHSA-cpwx-vrp4-4pq7" in ids
    assert "OSV-WITHDRAWN-1" not in ids


def test_last_affected_without_fixed_is_not_coverable() -> None:
    record = {
        "id": "CVE-LA",
        "affected": [
            {
                "package": {"name": "demo", "ecosystem": "PyPI"},
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "0"}, {"last_affected": "1.2.3"}],
                    }
                ],
            }
        ],
    }
    vuln = vulnerability_from_osv(record, package_ref())
    assert vuln is not None
    assert vuln.pypi_ecosystem_ranges[0].last_affected_without_fixed is True
    assert not vuln.pypi_ecosystem_ranges[0].is_coverable()


def test_git_only_range_is_non_ecosystem_fix() -> None:
    record = {
        "id": "CVE-GIT",
        "affected": [
            {
                "package": {"name": "demo", "ecosystem": "PyPI"},
                "ranges": [
                    {
                        "type": "GIT",
                        "repo": "https://example.com/demo.git",
                        "events": [{"introduced": "aaa"}, {"fixed": "bbb"}],
                    }
                ],
            }
        ],
    }
    vuln = vulnerability_from_osv(record, package_ref())
    assert vuln is not None
    assert vuln.pypi_ecosystem_ranges == ()
    assert vuln.has_non_ecosystem_fix is True


def test_osv_http_error_fails_closed() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="nope")

    source = OsvSource(client=httpx.Client(transport=httpx.MockTransport(handler)))
    with pytest.raises(VulnerabilitySourceError, match="jinja2"):
        source.find_vulnerabilities([package_ref("jinja2", "3.1.4")])
