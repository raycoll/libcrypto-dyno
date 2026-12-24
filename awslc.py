"""Identify the vendored s2n-bignum revision and run AWS-LC's importer."""
from pathlib import Path
import re
import subprocess
import tempfile

from sources import checkout, checksum, env, git

AREA = "third_party/s2n-bignum"
META = AREA + "/META.yml"
VENDOR = AREA + "/s2n-bignum-imported"


def check_dependency(path, revision):
    if git(path, "rev-parse", "--show-prefix"):
        raise ValueError("Use the root of a separate s2n-bignum checkout, not a subdirectory")
    markers = {"include/s2n-bignum.h", "arm", "x86"}
    names = git(path, "ls-tree", "--name-only", revision, "--", *sorted(markers))
    if set(names.splitlines()) != markers:
        raise ValueError("Expected s2n-bignum sources at the selected revision. "
                         "Use a separate s2n-bignum checkout or omit the override.")


def metadata(text):
    values = {}
    for line in text.splitlines():
        key, _, value = line.partition(":")
        values[key.strip()] = value.strip()
    if not re.fullmatch("[0-9a-f]{40}", values.get("commit", "")):
        raise ValueError("Invalid vendored dependency metadata")
    return values


def vendored_commit(path, revision):
    if not git(path, "ls-tree", "--name-only", revision, "--", META):
        return None
    return metadata(git(path, "show", revision + ":" + META))["commit"]


def integrate(dest, dep, sources, paths, receipt):
    area = dest / AREA
    vendor = VENDOR
    previous = git(dest, "rev-parse", "HEAD:" + vendor)
    receipt.update(original=metadata(git(dest, "show", "HEAD:" + META)), original_tree=previous,
                   importer_sha256=checksum((area / "import.sh").read_bytes()))
    if dep["mode"] == "import":
        key = dep["source"]
        with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
            mirror = Path(tmp).resolve() / "input"
            checkout(paths[key], sources[key], mirror)
            git(mirror, "branch", "dyno-pin", sources[key]["commit"])
            # Only the isolated checkout is changed. Preserve the upstream importer.
            git(dest, "rm", "-qr", "--", vendor)
            config = dict(env(), GITHUB_REPOSITORY="dyno/input", GITHUB_TARGET="dyno-pin",
                          GIT_CONFIG_COUNT="1",
                          GIT_CONFIG_KEY_0="url." + mirror.as_uri() + ".insteadOf",
                          GIT_CONFIG_VALUE_0="https://github.com//dyno/input")
            with (dest.parent / (dest.name + ".import.log")).open("x") as log:
                subprocess.run(["bash", "import.sh"], cwd=area, env=config,
                               stdout=log, stderr=subprocess.STDOUT, check=True)
            if metadata((dest / META).read_text())["commit"] != sources[key]["commit"]:
                raise ValueError("Importer selected an unexpected commit")
        git(dest, "add", "-f", "--", vendor, META)
        patch = subprocess.check_output(["git", "-C", dest, "diff", "--cached",
                                         "--binary", "HEAD"], env=env())
        (dest.parent / (dest.name + ".patch")).write_bytes(patch)
        receipt["patch_sha256"] = checksum(patch)
    tree = git(dest, "write-tree")
    receipt.update(effective=metadata((dest / META).read_text()), effective_tree=tree,
                   vendor_tree=git(dest, "rev-parse", tree + ":" + vendor))
