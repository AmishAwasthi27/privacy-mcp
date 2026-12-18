"""The SBOM and lock file must describe what is actually installed and required."""
import importlib.metadata as md
import json
import re
import sys

import pytest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def canon(n):
    return re.sub(r"[-_.]+", "-", n).lower()


def test_sbom_covers_every_direct_requirement():
    sbom = json.loads((REPO / "sbom" / "sbom.json").read_text())
    names = {canon(c["name"]) for c in sbom["components"]}
    for line in (REPO / "requirements.txt").read_text().splitlines():
        m = re.match(r"^([A-Za-z0-9_.\-]+)", line.strip())
        if m and not line.strip().startswith("#"):
            assert canon(m.group(1)) in names, m.group(1)


@pytest.mark.skipif(
    not sys.platform.startswith("linux"),
    reason="requirements.lock was generated on Linux (pins Linux-only wheels such as pillow 13.0.0.post1 and jeepney)",
)
def test_lock_versions_match_installed():
    for line in (REPO / "sbom" / "requirements.lock").read_text().splitlines():
        name, ver = line.split("==")
        assert md.version(name) == ver, f"{name}: lock {ver} != installed {md.version(name)} (re-run sbom/generate_sbom.py)"


def test_no_unknown_licenses_and_closure_is_transitive():
    sbom = json.loads((REPO / "sbom" / "sbom.json").read_text())
    libs = [c for c in sbom["components"] if c.get("type") == "library"]
    assert len(libs) > 40
    assert all(c["license"] != "UNKNOWN" for c in libs)
    assert any(c["category"] == "transitive" for c in libs)
