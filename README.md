# SBOM remediation flow (V0)

Python 3.12+ CLI that reads a CycloneDX JSON SBOM, queries OSV for explicit PyPI packages, and prints package-local remediation *candidates* plus advisory validation steps.

```text
CycloneDX JSON → normalized PyPI packages → OSV enrichment adapter
  → normalized findings (FixEvidence)
  → deterministic package-local remediation recommendations
  → advisory validation steps → CLI report
```

CycloneDX + OSV is the supported input path today. Remediation logic consumes scanner-neutral fix evidence so additional scanner adapters can be added later without becoming a general-purpose vulnerability scanner.

This is a learning / portfolio project, not a production scanner.

## Assumptions

- Input is CycloneDX **JSON** (not XML or SPDX), and only the V0 field subset: `bomFormat`, `specVersion`, `metadata.component`, and `components[]` (including nested `components`) with `bom-ref`, `type`, `name`, `version`, and `purl`.
- SBOM versions are **resolved**, not ranges.
- A component is queried only when it has an explicit `pkg:pypi/...` purl. Names that merely look like Python packages are skipped.
- OSV is the system of record for whether the **current** version is affected. V0 does not re-implement range matching and does not re-query the candidate version.
- `recommended_fixed_version_candidate` is an upgrade-target heuristic from listed PyPI `fixed` events. It is **not** a verified unaffected version. Unresolved findings stay unresolved.
- The tool does not edit lockfiles and does not run validation or upgrade commands.

## Educational parser note

V0 parses a constrained CycloneDX subset by hand so the inventory mapping is easy to explain. That is a project-specific educational choice. A production implementation should evaluate maintained standards libraries rather than assuming a custom parser is preferable.

## Usage

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

sbom-remediate path/to/sbom.json
sbom-remediate path/to/sbom.json --format json
sbom-remediate path/to/sbom.json --format json -o report.json
```

Exit codes: `0` analysis completed, `2` invalid SBOM, `3` OSV/network failure. Findings do not fail the process.

## Tests

```bash
pytest
# optional live OSV call:
SBOM_REMEDIATE_NETWORK=1 pytest -m network
```
