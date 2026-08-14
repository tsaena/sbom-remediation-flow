import json
import os

import pytest

from sbom_remediation.cli import EXIT_INVALID_SBOM, EXIT_OK, EXIT_SOURCE, main
from sbom_remediation.exceptions import VulnerabilitySourceError
from sbom_remediation.models import RemediationStatus, Vulnerability
from sbom_remediation.pipeline import analyze
from sbom_remediation.sources import OsvSource

from tests.fakes import FakeVulnerabilitySource
from tests.helpers import (
    GOLDEN,
    OSV,
    SBOMS,
    coverable_vuln,
    package_ref,
    uncoverable_vuln,
)


def _mixed_source() -> FakeVulnerabilitySource:
    return FakeVulnerabilitySource(
        {
            ("demo", "1.0.0"): (
                coverable_vuln("CVE-A", "2.5"),
                coverable_vuln("CVE-B", "2.8"),
                uncoverable_vuln("CVE-C"),
            )
        }
    )


def test_pipeline_mixed_coverage() -> None:
    report = analyze(SBOMS / "demo.json", _mixed_source())
    assert report.packages_queried == 1
    assert [f.vulnerability.id for f in report.findings] == ["CVE-A", "CVE-B", "CVE-C"]
    rem = report.remediations[0]
    assert rem.status is RemediationStatus.UPGRADE_AVAILABLE
    assert rem.recommended_fixed_version_candidate == "2.8"
    assert [f.vulnerability.id for f in rem.covered_findings] == ["CVE-A", "CVE-B"]
    assert [f.vulnerability.id for f in rem.unresolved_findings] == ["CVE-C"]
    assert report.validation_plans[0].steps
    assert any(step.kind == "review_unresolved" for step in report.validation_plans[0].steps)


def test_pipeline_does_not_query_name_only_requests() -> None:
    source = FakeVulnerabilitySource({})
    report = analyze(SBOMS / "name-only-requests.json", source)
    assert source.queried == []
    assert report.packages_queried == 0
    assert report.remediations == ()
    assert report.skipped[0].reason == "missing_purl"


def test_pipeline_deduplicates_before_query() -> None:
    source = FakeVulnerabilitySource({})
    report = analyze(SBOMS / "duplicates.json", source)
    keys = [(pkg.name, pkg.version) for pkg in source.queried]
    assert keys == [("demo", "1.0.0")]
    assert report.packages_queried == 1
    assert report.components_seen == 2


def test_cli_golden_text(capsys) -> None:
    sbom = SBOMS / "demo.json"
    code = main([str(sbom), "--format", "text"], source=_mixed_source())
    assert code == EXIT_OK
    rendered = capsys.readouterr().out.replace(str(sbom), "SBOM_PATH")
    expected = (GOLDEN / "mixed-coverage.txt").read_text()
    assert rendered == expected
    assert "Unresolved: CVE-C" in rendered
    assert "safe version" not in rendered.lower()
    assert "fully remediated" not in rendered.lower()


def test_cli_json_round_trip(tmp_path) -> None:
    out = tmp_path / "report.json"
    sbom = SBOMS / "demo.json"
    code = main(
        [str(sbom), "--format", "json", "-o", str(out)],
        source=_mixed_source(),
    )
    assert code == EXIT_OK
    payload = json.loads(out.read_text())
    rem = payload["remediations"][0]
    assert rem["status"] == "upgrade_available"
    assert rem["recommended_fixed_version_candidate"] == "2.8"
    assert [f["vulnerability"]["id"] for f in rem["covered_findings"]] == ["CVE-A", "CVE-B"]
    assert [f["vulnerability"]["id"] for f in rem["unresolved_findings"]] == ["CVE-C"]
    blob = json.dumps(payload).lower()
    assert "safe version" not in blob
    assert "fully remediated" not in blob


def test_cli_invalid_sbom(tmp_path, capsys) -> None:
    path = tmp_path / "bad.json"
    path.write_text("{")
    assert main([str(path)]) == EXIT_INVALID_SBOM
    assert "JSON" in capsys.readouterr().err


class _FailingSource:
    def find_vulnerabilities(self, packages):
        raise VulnerabilitySourceError("boom")


def test_cli_source_failure(capsys) -> None:
    assert main([str(SBOMS / "demo.json")], source=_FailingSource()) == EXIT_SOURCE
    assert "boom" in capsys.readouterr().err


def test_wrapper_script_bootstraps_without_pythonpath() -> None:
    import subprocess
    import sys
    from pathlib import Path

    wrapper = Path(__file__).resolve().parents[1] / "scripts" / "sbom-remediate"
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    result = subprocess.run(
        [sys.executable, str(wrapper), "--help"],
        check=False,
        capture_output=True,
        text=True,
        env=env,
        cwd=wrapper.parents[1],
    )
    assert result.returncode == 0, result.stderr
    assert "CycloneDX JSON SBOM" in result.stdout


@pytest.mark.network
@pytest.mark.skipif(os.environ.get("SBOM_REMEDIATE_NETWORK") != "1", reason="live OSV disabled")
def test_live_osv_jinja2() -> None:
    source = OsvSource()
    package = package_ref("jinja2", "3.1.4")
    result = source.find_vulnerabilities([package])
    assert isinstance(result[package], tuple)
    recorded_ids = {
        vuln["id"] for vuln in json.loads((OSV / "jinja2-3.1.4-query.json").read_text())["vulns"]
    }
    live_ids = {vuln.id for vuln in result[package]}
    assert recorded_ids & live_ids
    assert all(isinstance(vuln, Vulnerability) for vuln in result[package])
