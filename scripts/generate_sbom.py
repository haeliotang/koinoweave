#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Write a CycloneDX 1.6 SBOM of the applications and the SHA-256 of built files.

The packages are those that `cargo tree` reports as normal or build dependencies of kw-cli, koinod
and kw-ffi for one target. Cryptographic details are in security/CRYPTO-INVENTORY.json. The output
has no time stamp, so the same input gives the same file.

Usage: python3 scripts/generate_sbom.py --out DIR [--target TRIPLE] [FILE...]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APPS = ("kw-cli", "koinod", "kw-ffi")


def run(*command: str) -> str:
    return subprocess.run(command, cwd=ROOT, check=True, text=True, stdout=subprocess.PIPE).stdout


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--target", default=re.search(r"^host: (\S+)", run("rustc", "-vV"), re.M)[1])
    parser.add_argument("files", type=Path, nargs="*")
    options = parser.parse_args()

    def tree(edges: str) -> set[tuple[str, str]]:
        packages = [part for app in APPS for part in ("-p", app)]
        text = run("cargo", "tree", "--locked", *packages, "--target", options.target, "-e", edges, "--prefix", "none")
        return set(re.findall(r"^(\S+) v(\S+)", text, re.M))

    linked, all_packages = tree("normal,no-proc-macro"), tree("normal,build")
    if not {"kw-kernel", "aws-lc-sys", "serde"} <= {name for name, _ in linked}:
        raise SystemExit("error: the dependency tree lacks known packages")
    metadata = {(p["name"], p["version"]): p
                for p in json.loads(run("cargo", "metadata", "--locked", "--format-version", "1"))["packages"]}
    checksums = {(p["name"], p["version"]): p.get("checksum")
                 for p in tomllib.loads((ROOT / "Cargo.lock").read_text("utf-8"))["package"]}
    components = []
    for name, version in sorted(all_packages):
        package, purl = metadata[name, version], f"pkg:cargo/{name}@{version}"
        component = {"type": "library", "bom-ref": purl, "name": name, "version": version,
                     "scope": "required" if (name, version) in linked else "excluded"}
        if checksums[name, version]:
            component["hashes"] = [{"alg": "SHA-256", "content": checksums[name, version]}]
        if package["license"]:
            component["licenses"] = [{"expression": package["license"].replace("/", " OR ")}]
        component["purl"] = purl
        if package["source"] and package["source"].startswith("git+"):
            component["properties"] = [{"name": "koinoweave:source", "value": package["source"]}]
        components.append(component)

    options.out.mkdir(parents=True, exist_ok=True)
    sums = []
    for file in options.files:
        target = options.out / file.name
        shutil.copyfile(file, target)
        sums.append((hashlib.sha256(target.read_bytes()).hexdigest(), file.name))
    version = metadata["kw-cli", next(v for n, v in all_packages if n == "kw-cli")]["version"]
    document = {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {
            "component": {"type": "application", "bom-ref": "koinoweave", "name": "koinoweave", "version": version},
            "properties": [{"name": "koinoweave:commit", "value": run("git", "rev-parse", "HEAD").strip()},
                           {"name": "koinoweave:target", "value": options.target}]},
        "components": components
        + [{"type": "file", "name": name, "hashes": [{"alg": "SHA-256", "content": digest}]} for digest, name in sums],
    }
    sbom = options.out / f"koinoweave-{options.target}.cdx.json"
    sbom.write_text(json.dumps(document, indent=2) + "\n", "utf-8")
    sums.append((hashlib.sha256(sbom.read_bytes()).hexdigest(), sbom.name))
    (options.out / "SHA256SUMS").write_text("".join(f"{digest}  {name}\n" for digest, name in sums), "utf-8")
    print(f"{len(components)} packages for {options.target}, {len(options.files)} files, in {options.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
