"""A CycloneDX 1.6 SBOM of a Verfy release (0.55.0): what the release is made of, for scanners and auditors.

    python scripts/sbom.py dist > dist/verfy-X.Y.Z.cdx.json

Verfy has no runtime dependencies: everything it runs ships in its own wheel (the Ed25519 code too, in pure Python).
The SBOM says so: one component for the package with the SHA-256 of each file in ``dist``, and each optional extra
(``verfy[fast]``, the framework integrations) as an optional component with the version range it allows. The file is
signed with Sigstore and listed in SHA256SUMS like the rest of the release.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def project() -> tuple[str, list[str], dict[str, list[str]]]:
    text = (ROOT / "verfy-cli" / "pyproject.toml").read_text("utf-8")
    version = re.search(r'^version = "([^"]+)"', text, re.M).group(1)
    deps = re.findall(r'"([^"]+)"', re.search(r"^dependencies = \[(.*?)\]", text, re.M | re.S).group(1))
    extras: dict[str, list[str]] = {}
    block = text.split("[project.optional-dependencies]", 1)[1].split("\n[", 1)[0] if "[project.optional-dependencies]" in text else ""
    for name, items in re.findall(r"^([\w-]+)\s*=\s*\[(.*?)\]", block, re.M | re.S):
        extras.setdefault(name, re.findall(r'"([^"]+)"', items))
    return version, deps, extras


def sbom(dist: Path) -> dict:
    version, deps, extras = project()
    files = sorted(p for p in dist.iterdir() if p.is_file() and p.name.startswith("verfy") and not p.name.endswith((".cdx.json", ".sigstore.json")) and p.name != "SHA256SUMS") if dist.exists() else []
    main = {
        "type": "application", "bom-ref": f"pkg:pypi/verfy@{version}", "name": "verfy", "version": version,
        "purl": f"pkg:pypi/verfy@{version}", "licenses": [{"license": {"id": "MIT"}}],
        "externalReferences": [{"type": "vcs", "url": "https://github.com/verfy-dev/verfy"}, {"type": "website", "url": "https://verfy.dev"}],
        "hashes": [], "properties": [{"name": "verfy:runtime-dependencies", "value": str(len(deps))}],
    }
    comps = []
    for p in files:
        comps.append({"type": "file", "bom-ref": f"file:{p.name}", "name": p.name,
                      "hashes": [{"alg": "SHA-256", "content": hashlib.sha256(p.read_bytes()).hexdigest()}]})
    seen = set()
    for extra, reqs in extras.items():
        for req in reqs:
            m = re.match(r"([A-Za-z0-9_.\-]+)(.*)", req)
            name, rng = m.group(1), m.group(2).strip()
            if (name, rng) in seen:
                continue
            seen.add((name, rng))
            comps.append({"type": "library", "bom-ref": f"pkg:pypi/{name.lower()}?extra={extra}", "name": name, "scope": "optional",
                          "purl": f"pkg:pypi/{name.lower()}", "properties": [{"name": "verfy:extra", "value": extra},
                                                                               {"name": "verfy:version-range", "value": rng or "any"}]})
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {"timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "component": main,
                     "tools": {"components": [{"type": "application", "name": "verfy scripts/sbom.py", "version": version}]}},
        "components": comps,
        "dependencies": [{"ref": main["bom-ref"], "dependsOn": [c["bom-ref"] for c in comps if c["type"] == "library" and c.get("scope") != "optional"]}],
    }


if __name__ == "__main__":
    print(json.dumps(sbom(Path(sys.argv[1] if len(sys.argv) > 1 else "dist")), indent=2))
