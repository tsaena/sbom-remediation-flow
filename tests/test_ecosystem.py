from sbom_remediation.models import ECOSYSTEM_PYPI, normalize_ecosystem
import pytest


def test_normalize_ecosystem_accepts_aliases_to_canonical() -> None:
    assert normalize_ecosystem("PyPI") == ECOSYSTEM_PYPI
    assert normalize_ecosystem("pypi") == ECOSYSTEM_PYPI
    assert normalize_ecosystem(" PYPI ") == ECOSYSTEM_PYPI


def test_normalize_ecosystem_rejects_unknown() -> None:
    with pytest.raises(ValueError, match="unsupported"):
        normalize_ecosystem("npm")
