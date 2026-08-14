from sbom_remediation.models import RemediationStatus
from sbom_remediation.remediation import recommend
from sbom_remediation.render import to_json, to_text

from tests.helpers import coverable_vuln, finding, package_ref, uncoverable_vuln


def test_two_coverable_cves_candidate_is_max_fix_floor() -> None:
    package = package_ref()
    rem = recommend(
        package,
        [
            finding(package, coverable_vuln("CVE-A", "2.5")),
            finding(package, coverable_vuln("CVE-B", "2.8")),
        ],
    )
    assert rem.status is RemediationStatus.UPGRADE_AVAILABLE
    assert rem.recommended_fixed_version_candidate == "2.8"
    assert [f.vulnerability.id for f in rem.covered_findings] == ["CVE-A", "CVE-B"]
    assert rem.unresolved_findings == ()


def test_mixed_coverage_leaves_unresolved_finding() -> None:
    package = package_ref()
    rem = recommend(
        package,
        [
            finding(package, coverable_vuln("CVE-A", "2.5")),
            finding(package, coverable_vuln("CVE-B", "2.8")),
            finding(package, uncoverable_vuln("CVE-C")),
        ],
    )
    assert rem.status is RemediationStatus.UPGRADE_AVAILABLE
    assert rem.recommended_fixed_version_candidate == "2.8"
    assert [f.vulnerability.id for f in rem.covered_findings] == ["CVE-A", "CVE-B"]
    assert [f.vulnerability.id for f in rem.unresolved_findings] == ["CVE-C"]
    lowered = rem.rationale.lower()
    assert "cve-c" in lowered
    assert "unresolved" in lowered
    assert "safe version" not in lowered
    assert "fully remediated" not in lowered


def test_unbounded_range_is_not_covered_by_max_fixed() -> None:
    package = package_ref()
    rem = recommend(
        package,
        [
            finding(package, coverable_vuln("CVE-A", "2.5")),
            finding(package, uncoverable_vuln("CVE-UNBOUNDED", unbounded=True, fixed="2.5")),
        ],
    )
    assert rem.recommended_fixed_version_candidate == "2.5"
    assert [f.vulnerability.id for f in rem.covered_findings] == ["CVE-A"]
    assert [f.vulnerability.id for f in rem.unresolved_findings] == ["CVE-UNBOUNDED"]


def test_git_only_fix_has_no_candidate() -> None:
    package = package_ref()
    rem = recommend(package, [finding(package, uncoverable_vuln("CVE-GIT", git_only=True))])
    assert rem.status is RemediationStatus.NON_ECOSYSTEM_FIX_ONLY
    assert rem.recommended_fixed_version_candidate is None
    assert rem.covered_findings == ()
    assert rem.unresolved_findings[0].vulnerability.id == "CVE-GIT"


def test_no_fix_evidence() -> None:
    package = package_ref()
    rem = recommend(package, [finding(package, uncoverable_vuln("CVE-NONE"))])
    assert rem.status is RemediationStatus.NO_KNOWN_FIX
    assert rem.recommended_fixed_version_candidate is None


def test_render_mixed_coverage_does_not_overclaim() -> None:
    from sbom_remediation.models import AnalysisReport
    from sbom_remediation.validation import generate_plan

    package = package_ref()
    rem = recommend(
        package,
        [
            finding(package, coverable_vuln("CVE-A", "2.5")),
            finding(package, coverable_vuln("CVE-B", "2.8")),
            finding(package, uncoverable_vuln("CVE-C")),
        ],
    )
    report = AnalysisReport(
        source_path="demo.json",
        components_seen=1,
        packages_queried=1,
        skipped=(),
        findings=rem.findings,
        remediations=(rem,),
        validation_plans=(generate_plan(rem),),
    )
    text = to_text(report)
    payload = to_json(report)
    for blob in (text, payload):
        lowered = blob.lower()
        assert "safe version" not in lowered
        assert "fully remediated" not in lowered
        assert "CVE-C" in blob
        assert "Unresolved: CVE-C" in text or '"unresolved_findings"' in payload
