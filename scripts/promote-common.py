#!/usr/bin/env python3
"""Promote a previously qualified Maven layout without invoking the build lifecycle."""
import argparse
import hashlib
from pathlib import Path
import re
import subprocess
import tempfile
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
URL = "https://maven.pkg.github.com/busystack/dav-server-common"
ID = "busystack-release"


def require(value, message):
    if not value:
        raise SystemExit(message)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True).strip()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("stage", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--publish-github", action="store_true", help="Owner-approved release only")
    mode.add_argument("--verify-github", action="store_true", help="Only read back existing bytes")
    parser.add_argument("--approved-inventory", help="Independently recorded SHA-256 of SHA256SUMS")
    args = parser.parse_args()
    stage = args.stage.resolve(strict=True)
    commit = git("rev-parse", "HEAD")
    require((stage / "SOURCE").read_text().strip() == commit, "Source revision mismatch")
    require(not git("status", "--porcelain"), "Use a clean checkout")
    pom = ET.parse(ROOT / "pom.xml").getroot()
    version = pom.findtext("{*}version", "")
    name = pom.findtext("{*}artifactId")
    require(name == "dav-server-common" and pom.findtext("{*}groupId") == "org.busystack"
            and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version), "Incorrect Maven coordinates")
    inventory = stage / "SHA256SUMS"
    print("Source", commit, "inventory SHA-256", sha(inventory), flush=True)
    external = args.publish_github or args.verify_github
    if external:
        require(args.approved_inventory == sha(inventory), "Approved inventory mismatch")
        require(git("rev-parse", "v" + version + "^{commit}") == commit, "Release tag mismatch")
    hashes = {}
    for line in inventory.read_text().splitlines():
        digest, path = line.split("  ", 1)
        require(re.fullmatch(r"[a-f0-9]{64}", digest) and path not in hashes, "Invalid inventory")
        item = (stage / path).resolve(strict=True)
        require(item.is_relative_to(stage) and item.is_file() and sha(item) == digest,
                "Staged file failed checksum verification")
        hashes[path] = digest
    relative = Path("org/busystack") / name / version
    files = [relative / (name + "-" + version + suffix)
             for suffix in (".jar", ".pom", "-cyclonedx.json")]
    require(all(str(item) in hashes for item in files), "Missing release artifacts")
    jar, descriptor, sbom = [stage / item for item in files]
    require(descriptor.read_bytes() == (ROOT / "pom.xml").read_bytes(), "POM mismatch")
    with tempfile.TemporaryDirectory(prefix="dav-promotion-") as tmp:
        directory = Path(tmp)
        destination = directory / "registry"
        url = URL if external else destination.as_uri()
        def invoke(cache, goal, *options):
            subprocess.run([str(ROOT / "mvnw"), "-B", "-ntp",
                            "-Dmaven.repo.local=" + str(directory / cache), goal, *options],
                           cwd=directory, check=True)
        if not args.verify_github:
            if args.publish_github:
                # Use the authenticated registry index. A denied or unavailable index must abort.
                owner_type = subprocess.check_output(
                    ["gh", "api", "users/busystack", "--jq", ".type"], text=True).strip()
                require(owner_type in ("User", "Organization"), "Unknown registry owner")
                owner = "orgs/busystack" if owner_type == "Organization" else "users/busystack"
                def registry(path, query):
                    return subprocess.check_output(["gh", "api", "--paginate", path, "--jq", query],
                                                   text=True).splitlines()
                packages = registry(owner + "/packages?package_type=maven", ".[].name")
                package = "org.busystack." + name
                if package in packages:
                    versions = registry(owner + "/packages/maven/" + package + "/versions", ".[].name")
                    require(version not in versions, "Release coordinate already exists")
            invoke("deploy-cache", "org.apache.maven.plugins:maven-deploy-plugin:3.1.4:deploy-file",
                   "-DrepositoryId=" + ID, "-Durl=" + url, "-Dfile=" + str(jar),
                   "-DpomFile=" + str(descriptor), "-DgeneratePom=false",
                   "-Dfiles=" + str(sbom), "-Dtypes=json", "-Dclassifiers=cyclonedx")
        # Use a second, empty Maven repository. Neither the stage nor a local install participates.
        for item, kind in zip(files, ("jar", "pom", "json:cyclonedx"), strict=True):
            invoke("read-cache", "org.apache.maven.plugins:maven-dependency-plugin:3.9.0:get",
                   "-DremoteRepositories=" + ID + "::default::" + url, "-Dtransitive=false",
                   "-Dartifact=org.busystack:" + name + ":" + version + ":" + kind)
            resolved = directory / "read-cache" / item
            require(sha(resolved) == hashes[str(item)], "Registry returned different bytes")
            require(item.name + ">" + ID + "=" in (resolved.parent / "_remote.repositories").read_text(),
                    "Unexpected registry origin")
            print("Verified", item.name, sha(resolved), flush=True)


if __name__ == "__main__":
    main()
