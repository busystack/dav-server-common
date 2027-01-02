#!/usr/bin/env python3
"""Bind the Maven inventory, repackager additions and loader classes to the executable."""
import hashlib
import json
from pathlib import Path
import sys
import zipfile


def verify(path, target):
    pinned = json.loads(Path(__file__).with_name("boot-runtime.json").read_text())
    with zipfile.ZipFile(path) as jar:
        original = jar.read("META-INF/sbom/application.cdx.json")
        if original != (target / "classes/META-INF/sbom/application.cdx.json").read_bytes():
            raise ValueError("The packaged and generated inventories disagree")
        bom = json.loads(original)
        loader = {name: hashlib.sha256(jar.read(name)).hexdigest() for name in jar.namelist()
                  if name.endswith(".class") and not name.startswith("BOOT-INF/")}
        if not loader or loader != pinned["loader"]["classes"]:
            raise ValueError("Unexpected executable loader classes")
        jars = [name for name in jar.namelist() if name.startswith("BOOT-INF/lib/") and name.endswith(".jar")]
        if not jars or len(set(jars)) != len(jars):
            raise ValueError("Missing or duplicate runtime libraries")
        for artifact, key in [("spring-boot-jarmode-tools", "tools"), ("spring-boot-loader", "loader")]:
            item = pinned[key]
            group = "org.springframework.boot"
            version = item["url"].split("/")[-2]
            purl = f"pkg:maven/{group}/{artifact}@{version}"
            bom["components"].append(dict(type="library", group=group, name=artifact, version=version,
                purl=purl, hashes=[{"alg": "SHA-256", "content": item["sha256"]}], **{"bom-ref": purl}))
        hashes = {h["content"]: component for component in bom["components"]
                  for h in component.get("hashes", []) if h["alg"] == "SHA-256"}
        actual = {}
        for name in sorted(jars):
            digest = hashlib.sha256(jar.read(name)).hexdigest()
            if digest not in hashes or name != "BOOT-INF/lib/" + hashes[digest]["name"] + "-" + hashes[digest]["version"] + ".jar":
                raise ValueError(f"Unverified nested library {name}")
            actual[name] = digest
        if pinned["tools"]["sha256"] not in actual.values():
            raise ValueError("Missing repackager tools")
        # Produce a separate inventory. Do not modify the SBOM or executable after building.
        bom.pop("serialNumber", None)
        (target / "packaged.cdx.json").write_text(json.dumps(bom, indent=2) + "\n")
        with path.open("rb") as source:
            identity = hashlib.file_digest(source, "sha256").hexdigest()
        (target / "runtime-inventory.json").write_text(json.dumps(dict(
            jarSha256=identity, sbomSha256=hashlib.sha256(original).hexdigest(),
            embeddedLibraries=actual, loaderClasses=loader), indent=2) + "\n")
        print("Compared", len(actual), "nested libraries and", len(loader), "loader classes")


if __name__ == "__main__":
    verify(Path(sys.argv[1]), Path(sys.argv[1]).parent)
