from __future__ import annotations

from pathlib import Path
from typing import Any

from sbom_remediation.exceptions import InvalidSbomError
from sbom_remediation.models import Component, SbomDocument


def load_sbom(path: str | Path) -> SbomDocument:
    """Load the V0 CycloneDX JSON subset. This is not a full schema validator."""

    source = Path(path)
    try:
        text = source.read_text(encoding="utf-8")
    except OSError as exc:
        raise InvalidSbomError(f"Cannot read SBOM: {source}") from exc

    import json

    try:
        raw = json.loads(text)
    except json.JSONDecodeError as exc:
        raise InvalidSbomError(f"SBOM is not valid JSON: {source}") from exc

    if not isinstance(raw, dict):
        raise InvalidSbomError("SBOM root must be a JSON object")

    bom_format = raw.get("bomFormat")
    if bom_format != "CycloneDX":
        raise InvalidSbomError("bomFormat must be 'CycloneDX'")

    spec_version = raw.get("specVersion")
    if spec_version is not None and not isinstance(spec_version, str):
        spec_version = str(spec_version)

    components: list[Component] = []
    metadata = raw.get("metadata")
    if isinstance(metadata, dict):
        meta_component = metadata.get("component")
        if isinstance(meta_component, dict):
            components.append(_parse_component(meta_component))
            _walk_nested(meta_component.get("components"), components)

    _walk_nested(raw.get("components"), components)

    return SbomDocument(
        bom_format="CycloneDX",
        spec_version=spec_version,
        source_path=str(source),
        components=tuple(components),
        raw_component_count=len(components),
    )


def _walk_nested(items: Any, out: list[Component]) -> None:
    if not isinstance(items, list):
        return
    for item in items:
        if not isinstance(item, dict):
            continue
        out.append(_parse_component(item))
        _walk_nested(item.get("components"), out)


def _optional_str(value: Any) -> str | None:
    if isinstance(value, str) and value.strip():
        return value
    return None


def _parse_component(raw: dict[str, Any]) -> Component:
    return Component(
        bom_ref=_optional_str(raw.get("bom-ref")),
        type=_optional_str(raw.get("type")),
        name=_optional_str(raw.get("name")),
        version=_optional_str(raw.get("version")),
        purl=_optional_str(raw.get("purl")),
        group=_optional_str(raw.get("group")),
    )
