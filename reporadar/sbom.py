"""CycloneDX 1.6 SBOM for the resolved direct dependencies, built with cyclonedx-python-lib."""
from __future__ import annotations

import json

from cyclonedx.model.bom import Bom
from cyclonedx.model.component import Component, ComponentScope, ComponentType
from cyclonedx.output.json import JsonV1Dot6
from packageurl import PackageURL

from .models import Dependency


def build_sbom(repo: str, deps: list[Dependency]) -> dict:
    bom = Bom()
    bom.metadata.component = Component(name=repo, type=ComponentType.APPLICATION, bom_ref=f"repo:{repo}")
    seen = set()
    for d in deps:
        ref = f"{d.purl}#{d.manifest}"
        if ref in seen:
            continue
        seen.add(ref)
        comp = Component(
            name=d.name, version=d.version or "", type=ComponentType.LIBRARY,
            purl=PackageURL.from_string(d.purl), bom_ref=ref,
            scope=ComponentScope.OPTIONAL if d.scope == "dev" else ComponentScope.REQUIRED,
        )
        bom.components.add(comp)
        bom.register_dependency(bom.metadata.component, [comp])
    return json.loads(JsonV1Dot6(bom).output_as_string())
