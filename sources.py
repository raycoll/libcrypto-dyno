"""Freeze local Git commits and materialize isolated benchmark inputs."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


def env():
    return {**{k: v for k, v in os.environ.items() if not k.startswith("GIT_")},
            "GIT_ALLOW_PROTOCOL": "file", "GIT_NO_LAZY_FETCH": "1",
            "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_TERMINAL_PROMPT": "0"}


def git(root, *args):
    return subprocess.check_output(["git", "-C", root, *args], env=env(),
                                   text=True).strip()


def save(path, obj):
    with path.open("x") as out:
        json.dump(obj, out, indent=2, sort_keys=True)
        out.write("\n")


def checksum(data):
    return hashlib.sha256(data).hexdigest()


def mappings(lock):
    return lock.with_suffix(lock.suffix + ".local.json")


def reject_unknown(obj, allowed, location):
    if not isinstance(obj, dict):
        raise ValueError(f"Expected an object at {location}")
    extra = sorted(set(obj) - allowed)
    if extra:
        raise ValueError(f"{location} has unexpected fields: {', '.join(extra)}")


def validate(spec, supplied=None):
    from providers import ADAPTERS
    from curves import curve_of
    reject_unknown(spec, {"curve", "name", "schema_version", "profile", "sources", "left", "right"}, "spec")
    curve_of(spec)
    if spec["schema_version"] != 2 or spec["profile"] not in ("default", "small"):
        raise ValueError("Expected schema_version 2 and profile default or small")
    for side in ("left", "right"):
        if supplied and side in supplied:
            continue
        arm = spec[side]
        reject_unknown(arm, {"source", "bignum", "dispatch_request"}, side)
        provider = spec["sources"][arm["source"]]["repo"]
        if provider not in ADAPTERS:
            raise ValueError("Each side needs a libcrypto source")
        if "dispatch_request" in arm:
            from dispatch import request
            if request(provider, arm["dispatch_request"]) != arm["dispatch_request"]:
                raise ValueError("Specify a named dispatch preset or omit dispatch_request")
        if provider == "fastp":
            source = spec["sources"][arm["source"]]
            if spec["profile"] != "default" or any(k in source for k in ("patch", "patch_sha256", "url")):
                raise ValueError("Use a local crypto-notes checkout at a committed revision with the default profile")
        if "bignum" in arm:
            dep = arm["bignum"]
            if provider != "aws-lc" or dep["mode"] not in ("import", "vendored"):
                raise ValueError("Only AWS-LC supports bignum import or vendored mode")
            allowed = {"mode", "source"} if dep["mode"] == "import" else {"mode"}
            reject_unknown(dep, allowed, f"{side}.bignum in {dep['mode']} mode")
            if dep["mode"] == "import" and spec["sources"][dep["source"]]["repo"] != "s2n-bignum":
                raise ValueError("Expected an s2n-bignum source")


def fetch_source(src, lock, key):
    """Acquire one explicit public ref. Never resolve a moving ref without its pin."""
    from urllib.parse import urlsplit
    url = src["url"]
    parsed = urlsplit(url)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None or
            parsed.password is not None or parsed.query or parsed.fragment):
        raise ValueError("Use a public HTTPS repository without credentials")
    expected = src["expected"]
    if not re.fullmatch(r"[a-f0-9]{40}", expected):
        raise ValueError("Supply expected full commit ID")
    ref = src["ref"]
    if not (ref.startswith("refs/") or ref == expected) or ":" in ref:
        raise ValueError("Use a full fetch ref or the expected object ID")
    path = lock.resolve().parent / (lock.name + "." + key + ".git")
    path.mkdir()
    git(path, "init", "--quiet", "--bare")
    config = dict(env(), GIT_ALLOW_PROTOCOL="https")
    subprocess.run(["git","-C",path,"fetch","--quiet","--depth=1","--no-tags",url,ref],
                   env=config,check=True)
    actual = git(path,"rev-parse","FETCH_HEAD^{commit}")
    if actual != expected:
        raise ValueError(f"Upstream moved to {actual}. Expected {expected}. Use a new lock.")
    git(path,"update-ref","refs/dyno/input",actual)
    return path


def plan(spec_file, lock, offline=True, supplied=None):
    spec = json.loads(spec_file.read_bytes())
    validate(spec, supplied)
    paths = {}
    if lock.exists() or mappings(lock).exists():
        raise FileExistsError(lock)
    for key, src in spec["sources"].items():
        if not re.fullmatch("[A-Za-z0-9_-]+", key):
            raise ValueError("Use alphanumeric source IDs with hyphens or underscores")
        patch = src.pop("patch", None)
        if set(src) == {"path", "ref", "repo"}:
            path = (spec_file.parent / src.pop("path")).resolve(strict=True)
            requested = src["ref"]
        elif set(src) == {"url", "ref", "repo", "expected"}:
            if offline:
                raise ValueError("Remote source disabled by --offline. Select a local checkout.")
            path = fetch_source(src, lock, key)
            requested = src["expected"]
        else:
            raise ValueError("Supply path, ref and repo, or url, ref, expected and repo")
        if patch is not None:
            if src["repo"] == "s2n-bignum":
                raise ValueError("Select a local bignum commit for the import")
            file = (spec_file.parent / patch).resolve(strict=True)
            paths["patch:"+key] = str(file)
            src["patch_sha256"] = checksum(file.read_bytes())
        paths[key] = str(path)
        sha = git(path, "rev-parse", "--verify", "--end-of-options", requested + "^{commit}")
        src["commit"] = sha
        src["tree"] = git(path, "rev-parse", sha + "^{tree}")
        raw = git(path, "cat-file", "commit", sha).split("\n\n", 1)[0]
        src["parents"] = re.findall(r"^parent (\w+)$", raw, re.M)
        if git(path, "rev-parse", "--is-bare-repository") == "false":
            excluded = git(path, "status", "--porcelain", "--untracked-files=all")
            if excluded:
                print(f"Excluded edits in {key}:\n{excluded}", file=sys.stderr)
    if lock.exists():
        raise FileExistsError(lock)
    if supplied:
        from supplied import inspect
        spec["format"] = "compare-archives-v1"
        for side, inputs in supplied.items():
            spec[side] = inspect(*inputs)
    save(mappings(lock), paths)
    save(lock, spec)
    return spec


def checkout(path, src, dest):
    sha = src["commit"]
    if not re.fullmatch("[a-f0-9]{40}", sha):
        raise ValueError("Expected immutable Git SHA")
    dest.mkdir()
    git(dest, "init", "-q")
    git(dest, "fetch", "-q", "--no-tags", "--depth=1", "--", path, sha)
    git(dest, "checkout", "--quiet", "--detach", sha)
    if git(dest, "rev-parse", "HEAD^{tree}") != src["tree"]:
        raise ValueError("Source tree mismatch")


def metadata(folder):
    values = {}
    for line in (folder / "META.yml").read_text().splitlines():
        key, _, value = line.partition(":")
        values[key.strip()] = value.strip()
    if not re.fullmatch("[0-9a-f]{40}", values["commit"]):
        raise ValueError("Invalid vendored dependency metadata")
    return values


def integrate(dest, dep, sources, paths, receipt):
    area = dest / "third_party/s2n-bignum"
    vendor = "third_party/s2n-bignum/s2n-bignum-imported"
    previous = git(dest, "rev-parse", "HEAD:" + vendor)
    receipt.update(original=metadata(area), original_tree=previous,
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
            if metadata(area)["commit"] != sources[key]["commit"]:
                raise ValueError("Importer selected an unexpected commit")
        git(dest, "add", "-f", "--", vendor, "third_party/s2n-bignum/META.yml")
        patch = subprocess.check_output(["git", "-C", dest, "diff", "--cached",
                                         "--binary", "HEAD"], env=env())
        (dest.parent / (dest.name + ".patch")).write_bytes(patch)
        receipt["patch_sha256"] = checksum(patch)
    tree = git(dest, "write-tree")
    receipt.update(effective=metadata(area), effective_tree=tree,
                   vendor_tree=git(dest, "rev-parse", tree + ":" + vendor))


def stage(lock, output, supplied=None, sides=("left", "right")):
    data = lock.read_bytes()
    spec = json.loads(data)
    if supplied and spec.pop("format") != "compare-archives-v1":
        raise ValueError("Expected an archive comparison lock")
    validate(spec, supplied)
    paths = json.loads(mappings(lock).read_bytes())
    output.mkdir(parents=True, exist_ok=False)
    result = {"lock_sha256": checksum(data), "profile": spec["profile"]}
    for side in sides:
        arm = spec[side]
        if supplied and side in supplied:
            from supplied import stage_archive
            result[side] = stage_archive(output / side, supplied[side], arm)
            continue
        key = arm["source"]
        src = spec["sources"][key]
        dest = output / side
        if src["repo"] == "fastp":
            from fastp import stage_note
            stage_note(paths[key], src, dest)
        else:
            checkout(paths[key], src, dest)
        receipt = dict(repo=src["repo"], commit=src["commit"], effective_tree=src["tree"])
        if "patch_sha256" in src:
            patch = Path(paths["patch:"+key]).read_bytes()
            if checksum(patch) != src["patch_sha256"]:
                raise ValueError("Patch changed after locking. Create a new lock.")
            subprocess.run(["git","-C",dest,"apply","--index","-"],input=patch,
                           env=env(),check=True)
            receipt["input_patch_sha256"] = src["patch_sha256"]
            receipt["effective_tree"] = git(dest,"write-tree")
        if src["repo"] == "aws-lc":
            integrate(dest, arm.get("bignum", {"mode": "vendored"}), spec["sources"], paths, receipt)
        result[side] = receipt
    save(output / "stage.json", result)
    return result
