# Design plan: scanner-neutral remediation boundary

Status: proposal only — **do not implement until approved**.

Goal: evolve this repository from a narrowly SBOM/OSV-oriented tool into a scanner-agnostic remediation intelligence layer, via the **smallest** architectural refactor that preserves what already works.

## North star

The project should eventually own:

```text
normalized vulnerability findings
  → remediation mapping
  → dependency/vulnerability graph
  → remediation workflow
  → validation workflow
```

It should **not** become a general-purpose vulnerability scanner.

External tools (Trivy, Grype, osv-scanner, commercial scanners, etc.) should eventually feed findings through adapters. The existing CycloneDX + OSV path remains one supported input path.

```text
External scanner A ─┐
External scanner B ─┼──→ scanner-specific adapter
CycloneDX + OSV ────┘
                              ↓
                    Normalized finding model
                              ↓
                    Remediation intelligence
                              ↓
                   Remediation / dependency graph
                              ↓
                    Remediation workflow
                              ↓
                     Validation workflow
```

Immediate objective: establish a clean scanner-neutral boundary so the remediation layer does not depend directly on OSV or CycloneDX structures.

**Not in scope yet:** dependency graph implementation, Trivy/Grype integration, multi-package remediation, APIs/services/UI/LLMs/databases, extra ecosystems, dependency resolution, or remediation execution.

---

## A. Current architecture assessment

What is already well-shaped:

- **Clear layering** for a small CLI: parse → identity → source → findings → remediate → validate → render.
- **`Component` vs `PackageRef`** already separates SBOM-native fields from queryable identity. That is the right pattern for provenance vs normalization.
- **`VulnerabilitySource` Protocol** is a real seam (and already used by tests via `FakeVulnerabilitySource`). Enrichment-style adapters can plug in without a plugin framework.
- **`Finding` as `(package, vulnerability)`** is a good domain join for remediation and for a future `PackageVersion ──affected_by──▶ Vulnerability` edge.
- **`Remediation` already preserves uncertainty** (`covered_findings` / `unresolved_findings` / status / rationale) instead of pretending every finding is fixable.
- **Immutable dataclasses** and fail-closed OSV behavior fit an explainable remediation tool.
- CycloneDX parsing and OSV mapping are **localized** (`cyclonedx.py`, `identity.py`, `sources.py`), not scattered through remediation.

Bottom line: the pipeline shape is already close to the north star. The main gap is that the **domain vulnerability/fix model still speaks OSV/PyPI**.

---

## B. Current coupling / problems

| Coupling | Where it hurts |
|---|---|
| `Vulnerability.pypi_ecosystem_ranges: tuple[PypiRangeEvidence, ...]` | Remediation imports OSV ECOSYSTEM-range semantics (`unbounded`, `last_affected_without_fixed`, GIT via `has_non_ecosystem_fix`). |
| `PackageRef.ecosystem: Literal["PyPI"]` | Type-level PyPI lock; not wrong for V0 scope, but signals “domain = PyPI”. |
| `VulnerabilitySource` returns domain `Vulnerability` shaped by OSV | External scanners that already emit findings (Trivy/Grype) do not fit the “give me packages, I’ll enrich” contract without an awkward fake enrichment step. |
| Pipeline assumes CycloneDX inventory first | Correct for the current path; missing a second entry that accepts pre-normalized findings. |
| Validation copy assumes pip / regenerate CycloneDX | Fine for V0 PyPI path; not a domain-model blocker yet. |
| Canonicalized name replaces original | Original package name string is not preserved after `canonicalize_name`. |

What is *not* a problem yet: no need for registries, graphs, or multi-package remediation models. Those would be premature.

---

## C. Proposed scanner-neutral domain model

### Layer names (do not collapse these conceptually)

1. **Raw scanner output** — adapter-private (`dict` / file / API payload). Never imported by `remediation.py`.
2. **Normalized scanner evidence** — adapter output: package instance + vulnerability identity + normalized fix evidence + provenance.
3. **Domain `Finding`** — what remediation/validation consume. For V0.2 this can be the same object as (2); do not invent a parallel `FindingInput` type unless a second transformation appears.

Prefer **`Finding`** as the domain name. Prefer **`FixEvidence`** for fix payload. Avoid `FindingInput`.

### Keep mostly as-is

**`Component`** — SBOM-native only (CycloneDX adapter private-ish; fine in `models.py`).

**`PackageRef`** — keep as the package-instance handle for V0/V0.2:

```text
PackageRef
  ecosystem: str          # soften Literal["PyPI"] → str (still emit "PyPI" today)
  name: str               # normalized/canonical for matching
  version: str            # original installed version string
  parsed_version: Version # keep; remediation already depends on it
  purl: str | None        # allow None for non-SBOM scanners later; today always set
  bom_ref: str | None
  original_name: str | None  # NEW, optional — pre-canonical display/provenance
```

**Do not introduce now:** `PackageIdentity`, `PackageVersion`, `ComponentInstance`.

`PackageRef` already is “identity + installed version + light provenance.” Splitting it does not help ingestion or graph work until you have multiple instances of the same version or real dependency edges.

### Replace OSV-shaped fix fields on `Vulnerability`

Move `PypiRangeEvidence` **into the OSV adapter** (private helper module or keep as adapter-local type). Domain `Vulnerability` should not mention PyPI ranges.

```text
FixStatus
  KNOWN_VERSIONS      # usable package-version fix targets
  INCOMPLETE          # some evidence exists but not enough for a candidate
  NON_PACKAGE         # e.g. git/commit/config; not a version bump
  UNKNOWN             # no fix evidence

FixEvidence
  status: FixStatus
  fixed_versions: tuple[str, ...]   # only meaningful when status=KNOWN_VERSIONS
                                    # (or empty otherwise)
  # optional, tiny:
  detail: str | None                # short machine-ish reason, e.g. "unbounded_range"
```

```text
Vulnerability
  id: str
  aliases: tuple[str, ...]
  summary: str | None
  severity: str | None
  fix: FixEvidence                  # replaces pypi_ecosystem_ranges + has_non_ecosystem_fix
```

OSV mapping (adapter-only):

- coverable ECOSYSTEM ranges with parseable `fixed` → `KNOWN_VERSIONS` + union of fixed strings
- unbounded / `last_affected`-only / unparseable fixed → `INCOMPLETE` (+ detail)
- GIT/`fixed` without ecosystem versions → `NON_PACKAGE`
- nothing → `UNKNOWN`

If a record has mixed coverable + incomplete ranges, preserve today’s conservatism: treat as not coverable for candidate generation (`INCOMPLETE` or keep unresolved), matching current `is_coverable` “all ranges coverable” behavior.

### Finding + provenance

```text
Finding
  package: PackageRef
  vulnerability: Vulnerability
  source: str                       # NEW: "osv", later "trivy", "grype", ...
  source_vulnerability_id: str      # usually same as vulnerability.id; keep explicit
  dependency_path: tuple[str, ...]  # NEW optional, default (); unused until graph work
```

Provenance that must survive normalization:

| Value | Where |
|---|---|
| Original / display package name | `PackageRef.original_name` (new) + canonical `name` |
| Original version string | `PackageRef.version` |
| PURL | `PackageRef.purl` |
| CycloneDX `bom-ref` | `PackageRef.bom_ref` |
| Scanner/source name | `Finding.source` |
| Source vulnerability ID | `Finding.source_vulnerability_id` / `Vulnerability.id` |
| Aliases | `Vulnerability.aliases` |
| Raw fix evidence | stay in adapter logs/tests; do **not** stash full OSV JSON on the domain object. `FixEvidence.detail` is enough for explainability. |

### Remediation (keep for now)

```text
Remediation
  package: PackageRef
  findings / covered / unresolved
  status
  recommended_fixed_version_candidate
  rationale
```

**Do not introduce `PackageChange` / `RemediationCandidate` yet.**

Today’s `Remediation` *is* a single-package candidate. A premature `changes: tuple[PackageChange, ...]` of length 0–1 adds churn without a second consumer. Document the future shape in comments/README only:

```text
RemediationCandidate
  changes: PackageChange[]
  resolves / unresolved / introduced Finding[]
```

### ValidationPlan

Leave package-local and PyPI-flavored for now. It is presentation/advisory, not the scanner boundary.

### Adapter contract (one simple protocol, justified)

Keep enrichment protocol; clarify naming:

```text
VulnerabilitySource  # inventory enrichment
  find_vulnerabilities(packages) -> Mapping[PackageRef, tuple[Vulnerability, ...]]
```

Later (deferred implementation), a second entrypoint is enough—no registry:

```text
# future, not now:
# adapter.parse(raw) -> tuple[Finding, ...]
# pipeline.analyze_findings(findings) -> AnalysisReport
```

One protocol for enrichment is justified because it already exists and tests depend on it. Do not build a generic adapter framework.

### Graph prep without implementing a graph

Minimum decisions now (to avoid pain later):

- Treat `(ecosystem, name, version)` as the future graph node key — `PackageRef` already is this.
- Findings attach vulns to package versions — already `Finding(package, vulnerability)`.
- Keep version as string + optional parsed `Version`; do not introduce graph libraries.
- Optional `dependency_path` on `Finding` may exist as an empty default; unused until needed.
- Do not split `PackageIdentity` / `PackageVersion` yet.
- Do not introduce NetworkX, Neo4j, dependency resolution, or lockfile simulation.

---

## D. Data flow

### Existing CycloneDX + OSV path (preserved)

```text
CycloneDX JSON
  → load_sbom → Component[]                    # raw inventory (SBOM-native)
  → to_package_ref → PackageRef | Skip         # identity + provenance
  → OsvSource.find_vulnerabilities             # raw OSV JSON stays inside adapter
        → (private) PypiRangeEvidence / OSV events
        → Vulnerability{fix: FixEvidence}   # normalized evidence
  → Finding(package, vulnerability, source="osv", ...)
  → recommend(package, findings)               # uses FixEvidence only
  → generate_plan / render
```

Conceptually this *is* “CycloneDX inventory + OSV enrichment adapter → normalized evidence → remediation engine.” Do not delete the parser or OSV client.

### Future external scanner path (not implemented)

```text
Trivy/Grype/... report (raw)
  → scanner-specific adapter module
  → Finding[] with FixEvidence + source="trivy"|...
  → same recommend() / validation / render
```

Adapter plug-in point: a module function that returns `Finding`s (or, if enrichment-shaped, a `VulnerabilitySource`). Pipeline gains a findings entry later; not now.

---

## E. Minimal changes worth making now

1. **Introduce `FixStatus` + `FixEvidence`; put them on `Vulnerability`.**
2. **Move `PypiRangeEvidence` out of the remediation-facing model** (OSV-private). Update `vulnerability_from_osv` to emit `FixEvidence`.
3. **Retarget `remediation.is_coverable` / `fix_floor` / status mapping** to `FixEvidence` (no `pypi_*` / GIT flag reads).
4. **Add `Finding.source` (+ `source_vulnerability_id`); optional empty `dependency_path`.**
5. **Soften `PackageRef.ecosystem` to `str`; optionally add `original_name`.** Allow `purl: str | None` only if it does not create wide test churn—otherwise keep `str` until a non-PURL adapter exists.
6. **Docs/README:** redraw the north-star flow; state CycloneDX+OSV is one input path.
7. **Keep `VulnerabilitySource` as-is** aside from returning normalized `Vulnerability`s.

That is the scanner-neutral boundary. Everything else waits.

---

## F. Explicitly deferred

- Dependency / vulnerability graph, deltas `G0→G1`, NetworkX/Neo4j/etc.
- `PackageIdentity` / `PackageVersion` / `ComponentInstance` split
- `PackageChange` / multi-package `RemediationCandidate`
- Trivy/Grype/osv-scanner/commercial adapters
- Provider registries, plugins, config machinery
- `analyze_findings()` pipeline entry (until a second real adapter needs it)
- Multi-ecosystem support beyond typing `ecosystem: str`
- Dependency resolution, lockfile edits, execution of remediation/validation
- APIs, services, UI, LLMs/agents, databases
- Renaming the package/project away from `sbom-remediation`
- Replacing the educational CycloneDX parser

---

## G. Migration plan (behavior-preserving)

1. **Add** `FixStatus` / `FixEvidence` beside existing types; do not remove old fields yet.
2. **Teach OSV adapter** to populate both old fields and `fix` (dual-write).
3. **Switch remediation** to read `fix` only; keep tests green (update helpers to build `FixEvidence`).
4. **Remove** `pypi_ecosystem_ranges` / `has_non_ecosystem_fix` from public `Vulnerability`; keep range parsing as private OSV helpers.
5. **Add** `Finding.source` (default `"osv"` in pipeline); update render/JSON only if needed for golden files.
6. **Soft-touch `PackageRef`** (`ecosystem: str`, optional `original_name`).
7. **README** architecture note; no CLI behavior change expected.
8. Run full pytest (and golden) after each step.

Success criterion: same candidates, statuses, unresolved sets, and CLI exit codes for existing fixtures.

---

## H. Recommendation

**Option 2 — make only one or two targeted changes** (specifically the `FixEvidence` boundary + light provenance on `Finding` / `PackageRef`).

Why not a broad refactor now: the pipeline, `Finding`, `Remediation`, CycloneDX parser, and `VulnerabilitySource` seam already match the north star. A large model split (`PackageIdentity`, `PackageChange`, graph stubs) would burn churn without unlocking remediation intelligence.

Why not leave the model alone until after V0.1: remediation already depends on `PypiRangeEvidence` and `has_non_ecosystem_fix`. Every new remediation rule written against those fields deepens OSV coupling and makes the first external adapter harder. Normalizing fix evidence **before** more remediation logic is the smallest change that actually establishes the scanner-neutral boundary.

**Do next after approval:** implement E.1–E.5 only; leave adapters for Trivy/etc. and all graph/multi-package work deferred.

---

## Answers to pre-coding questions (summary)

| # | Question | Answer |
|---|---|---|
| 1 | Scanner-neutral input boundary | Adapters emit normalized `Vulnerability` + `FixEvidence`, joined as domain `Finding` with provenance. Raw payloads stay adapter-private. Do not name this `FindingInput`. |
| 2 | Split `PackageRef`? | **No** for V0/V0.2. Soften `ecosystem` to `str`; optionally add `original_name`. Defer `PackageIdentity` / `PackageVersion` / `ComponentInstance`. |
| 3 | `Vulnerability` / fix evidence | Move `PypiRangeEvidence` into OSV adapter. Domain uses small `FixEvidence` (`KNOWN_VERSIONS` / `INCOMPLETE` / `NON_PACKAGE` / `UNKNOWN`). |
| 4 | Provenance | Preserve original name/version, PURL, bom-ref, source, vuln id, aliases; do not embed raw OSV JSON on domain objects. |
| 5 | `Remediation` vs `PackageChange` | Keep current `Remediation`. Document future `RemediationCandidate` + `PackageChange`; do not implement multi-package yet. |
| 6 | Graph prep | Keep `(ecosystem, name, version)` as node key via `PackageRef`; optional empty `dependency_path`; no graph tech. |
| 7 | CycloneDX + OSV | Preserve; reframe as inventory + enrichment adapter into normalized findings. |
| 8 | External scanners | Future per-scanner modules emitting `Finding`s; one existing protocol is enough; no plugin system. |
