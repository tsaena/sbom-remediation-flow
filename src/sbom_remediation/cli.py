from __future__ import annotations

import argparse
import sys
from pathlib import Path

from sbom_remediation.exceptions import InvalidSbomError, VulnerabilitySourceError
from sbom_remediation.pipeline import analyze
from sbom_remediation.render import to_json, to_text
from sbom_remediation.sources import OsvSource, VulnerabilitySource

EXIT_OK = 0
EXIT_INVALID_SBOM = 2
EXIT_SOURCE = 3


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sbom-remediate",
        description=(
            "Analyze a CycloneDX JSON SBOM: enrich PyPI components via OSV, "
            "emit package-local remediation candidates and advisory validation steps."
        ),
    )
    parser.add_argument("sbom", help="Path to a CycloneDX JSON SBOM")
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format (default: text)",
    )
    parser.add_argument("-o", "--output", help="Write report to this file instead of stdout")
    return parser


def main(
    argv: list[str] | None = None,
    source: VulnerabilitySource | None = None,
) -> int:
    args = build_parser().parse_args(argv)
    vuln_source = source if source is not None else OsvSource()
    try:
        report = analyze(args.sbom, vuln_source)
    except InvalidSbomError as exc:
        print(str(exc), file=sys.stderr)
        return EXIT_INVALID_SBOM
    except VulnerabilitySourceError as exc:
        print(str(exc), file=sys.stderr)
        return EXIT_SOURCE

    rendered = to_json(report) if args.format == "json" else to_text(report)
    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
