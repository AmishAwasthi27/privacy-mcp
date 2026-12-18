"""
SBOM Generator
================
Spec ref: v2 spec, section 17 Phase 3 roadmap ("Reproducible builds + SBOM
+ signed releases"). This is a first, honest step toward that — not the
full roadmap item. See sbom/README.md for what this does and doesn't
cover.

Generates a lightweight CycloneDX-style JSON SBOM listing this project's
DIRECT dependencies (from requirements.txt) with resolved version,
license, and homepage — plus the pinned spaCy language model, which is a
real runtime dependency but isn't a normal PyPI package in requirements.txt.

Deliberately does NOT attempt a full transitive dependency closure here —
see sbom/README.md for why, and how to generate one properly in a clean
virtualenv if that's needed for a real release.

Run with: python -m sbom.generate_sbom
"""

from __future__ import annotations

import importlib.metadata as md
import json
import platform
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

# The spaCy language model isn't installed as a normal PyPI dependency
# (it's fetched as a direct wheel URL — see requirements.txt and
# README.md quick start), so it needs to be listed by hand here rather
# than discovered via importlib.metadata like everything else.
SPACY_MODEL = {
    "name": "en_core_web_sm",
    "version": "3.8.0",
    "type": "data-model",
    "source_url": (
        "https://github.com/explosion/spacy-models/releases/download/"
        "en_core_web_sm-3.8.0/en_core_web_sm-3.8.0-py3-none-any.whl"
    ),
    "purpose": "spaCy NER model used by Presidio for PII entity detection (privacy_engine/detectors/pii_detector.py)",
}


def _parse_requirements_with_categories(requirements_path: Path) -> dict[str, str]:
    """
    Extract package names AND which category they belong to, based on the
    comment header immediately preceding each block in requirements.txt.
    A real SBOM-accuracy concern: without this, a dev/test-only package
    (e.g. reportlab, only used to generate test PDFs in security_tests/)
    would be indistinguishable from an actual runtime dependency of the
    shipped product — misleading for anyone auditing what this software
    actually depends on to run.
    """
    category = "uncategorized"
    result: dict[str, str] = {}
    for line in requirements_path.read_text().splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("#"):
            # Section headers look like "# Core (required for Phase 1)" or
            # "# Dev / testing" — treat any comment line that isn't an
            # inline trailing comment as a new category label.
            category = stripped.lstrip("#").strip()
            continue
        # Skip inline-comment-only continuation lines (e.g. the pdf2image
        # system-package notes) — these don't start with a package name.
        match = re.match(r"^([A-Za-z0-9_.\-]+)", stripped)
        if match:
            result[match.group(1)] = category
    return result


def _resolve_license(metadata) -> str:
    """
    License metadata is inconsistent across packages — some use the
    modern `License-Expression` field (PEP 639), some the older `License`
    field, some only a `Classifier` line. Try each in order rather than
    reporting "UNKNOWN" when the information is actually there under a
    different key.

    Real bug found while building this: pandas' `License` field isn't a
    short identifier at all — it's a ~53KB blob of bundled third-party
    license text (NumPy, dateutil, and others' full license texts
    concatenated together), which is technically present but useless as
    an SBOM entry and would have bloated this file enormously. A short
    length cap treats an oversized `License` field as absent and falls
    through to the `Classifier` line instead, which reliably gives a
    clean "BSD License" for pandas.
    """
    license_expr = metadata.get("License-Expression")
    if license_expr:
        return license_expr

    license_field = metadata.get("License")
    if license_field and license_field.strip().upper() != "UNKNOWN" and len(license_field) < 200:
        return license_field

    for classifier in metadata.get_all("Classifier", []):
        if classifier.startswith("License ::"):
            return classifier.split("::")[-1].strip()

    return "UNKNOWN"


def _component_for(package_name: str, category: str) -> dict:
    dist = md.distribution(package_name)
    metadata = dist.metadata

    license_text = _resolve_license(metadata)
    homepage = metadata.get("Home-page", "") or metadata.get("Project-URL", "")

    return {
        "type": "library",
        "name": dist.metadata["Name"],
        "version": dist.version,
        "license": license_text,
        "homepage": homepage,
        "purl": f"pkg:pypi/{dist.metadata['Name'].lower()}@{dist.version}",
        "category": category,
        "runtimeDependency": "dev" not in category.lower() and "testing" not in category.lower(),
    }


def _canon(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _transitive_closure(direct: dict[str, str]) -> tuple[dict[str, dict], list[str]]:
    """
    Walk installed-package metadata (Requires-Dist) outward from the direct
    dependencies. Environment markers are evaluated for THIS interpreter and
    extras are not requested, so the result is the closure that is actually
    installed here — not a theoretical superset.

    Returns ({canonical_name: {"component": ..., "dependsOn": [...], "viaRuntime": bool}}, unresolved).
    """
    from packaging.requirements import InvalidRequirement, Requirement

    seen: dict[str, dict] = {}
    unresolved: list[str] = []
    queue = [(n, c, "dev" not in c.lower() and "testing" not in c.lower()) for n, c in direct.items()]
    while queue:
        name, category, runtime = queue.pop(0)
        key = _canon(name)
        if key in seen:
            seen[key]["viaRuntime"] = seen[key]["viaRuntime"] or runtime
            continue
        try:
            dist = md.distribution(name)
        except md.PackageNotFoundError:
            unresolved.append(name)
            continue
        comp = _component_for(name, category)
        deps: list[str] = []
        for raw in dist.requires or []:
            try:
                req = Requirement(raw)
            except InvalidRequirement:
                continue
            if req.marker is not None and not req.marker.evaluate({"extra": ""}):
                continue
            deps.append(_canon(req.name))
            queue.append((req.name, "transitive", runtime))
        seen[key] = {"component": comp, "dependsOn": sorted(set(deps)), "viaRuntime": runtime}
    return seen, unresolved


def generate_sbom() -> dict:
    requirements = REPO_ROOT / "requirements.txt"
    package_categories = _parse_requirements_with_categories(requirements)

    closure, unresolved = _transitive_closure(package_categories)
    components = []
    for key, info in sorted(closure.items()):
        comp = info["component"]
        comp["runtimeDependency"] = bool(info["viaRuntime"])
        comp["dependsOn"] = info["dependsOn"]
        components.append(comp)

    components.append(
        {
            "type": SPACY_MODEL["type"],
            "name": SPACY_MODEL["name"],
            "version": SPACY_MODEL["version"],
            "source_url": SPACY_MODEL["source_url"],
            "purpose": SPACY_MODEL["purpose"],
            "category": "Core (required for Phase 1)",
            "runtimeDependency": True,
        }
    )

    sbom = {
        "bomFormat": "CycloneDX-lite",  # NOT full CycloneDX spec-compliant — see sbom/README.md
        "specNote": (
            "Hand-rolled manifest of direct + transitive (installed) dependencies, "
            "inspired by CycloneDX's shape but not validated against the "
            "CycloneDX schema. See sbom/README.md before treating this as "
            "a formal SBOM for compliance purposes."
        ),
        "generatedAt": datetime.now(timezone.utc).isoformat(),
        "generatedBy": {
            "tool": "sbom/generate_sbom.py",
            "pythonVersion": sys.version,
            "platform": platform.platform(),
        },
        "component": {
            "type": "application",
            "name": "privacy-mcp",
            "version": "0.1.0",
        },
        "components": components,
        "unresolvedDependencies": unresolved,
    }
    return sbom


def main():
    sbom = generate_sbom()
    output_path = REPO_ROOT / "sbom" / "sbom.json"
    output_path.write_text(json.dumps(sbom, indent=2))
    # Exact-version lock of the closure: `pip install -r sbom/requirements.lock` reproduces it.
    lock = [f"{c['name']}=={c['version']}" for c in sbom["components"] if c.get("type") == "library"]
    (REPO_ROOT / "sbom" / "requirements.lock").write_text("\n".join(sorted(lock, key=str.lower)) + "\n")
    print(f"SBOM written to {output_path}")
    print(f"{len(sbom['components'])} components listed.")
    if sbom["unresolvedDependencies"]:
        print(f"WARNING: could not resolve: {sbom['unresolvedDependencies']}")


if __name__ == "__main__":
    main()
