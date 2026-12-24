"""Local verified workers. Materialize independent pairs before releasing the cache lock."""
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
import json
from providers import ADAPTERS
import os
import platform
import re
import shutil
import sys

from build import compile_worker, native_inputs
from dispatch import bind_workers
from curves import curve_of
from campaign import ROOT, command, digest
from sources import checksum, save, stage
from contextlib import contextmanager
import fcntl


@contextmanager
def exclusive(path):
    with path.open("a") as fd:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield


DEFAULT = Path("runs/.worker-cache-v1")
CONTROL = {"receipt.json", "receipt.sha256"}


def fingerprint(value):
    return checksum(json.dumps(value, sort_keys=True, separators=(",", ":")).encode())


def identity(spec, side, context):
    arm = spec[side]
    if arm.get("origin") == "supplied":
        inputs = dict(repo=arm["repo"], archive=arm["archive"], headers=arm["headers_sha256"])
    else:
        source = spec["sources"][arm["source"]]
        inputs = dict(repo=source["repo"], commit=source["commit"], tree=source["tree"],
                      patch=source.get("patch_sha256"))
        if "bignum" in arm:
            dep = arm["bignum"]
            inputs["mode"] = dep["mode"]
            if dep["mode"] == "import":
                pin = spec["sources"][dep["source"]]
                inputs.update(dependency=pin["commit"], vendor_source=pin["tree"])
    return dict(curve=curve_of(spec).name, inputs=inputs, profile=spec["profile"], context=context)


def environment(supplied, repo, curve):
    # Keep build-affecting settings in the key, never their raw values in the receipt.
    names = ("PATH", "CFLAGS", "CXXFLAGS", "ASMFLAGS", "LDFLAGS", "CPPFLAGS",
             "MACOSX_DEPLOYMENT_TARGET", "SDKROOT", "DEVELOPER_DIR", "CPATH",
             "LIBRARY_PATH", "C_INCLUDE_PATH", "CPLUS_INCLUDE_PATH", "RUSTUP_TOOLCHAIN",
             "GOFLAGS", "GOARCH", "GOOS", "CGO_ENABLED", "SOURCE_DATE_EPOCH")
    settings = {k:v for k,v in os.environ.items() if k in names or k.startswith("CMAKE_")}
    if not supplied and os.environ.get("ASM"):
        raise ValueError("Use --no-cache with a custom ASM compiler")
    if settings.get("CMAKE_TOOLCHAIN_FILE"):
        raise ValueError("Use --no-cache with an external CMake toolchain file")
    tools = {"clang":["--version"], "rustc":["-Vv"], "nm":None, "size":None}
    if not supplied:
        tools.update({"clang++":["--version"], "go":["version"], "cmake":["--version"],
                      "make":["--version"], "perl":["-v"], "git":["--version"], "ar":None})
    versions = {}
    for name, flags in tools.items():
        if name not in ADAPTERS[repo].tools(supplied):
            continue
        path = Path(shutil.which(name)).resolve()
        versions[name] = [str(path), digest(path), command(name,*flags) if flags else None]
    return dict(host=[platform.system(), platform.machine(), platform.release()],
                environment=fingerprint(settings), tools=fingerprint(versions), native=native_inputs(curve, repo),
                recipes={f:digest(ROOT/f) for f in ("build.py","awslc.py","fastp.py","worker_cache.py","sources.py",
                                                    "fastp_contract.py","curves.py","providers.py","supplied.py","suites.py",
                                                    "operations.json","operations-p521.json")})


def contents(folder):
    files = {}
    for path in sorted(folder.rglob("*")):
        name = path.relative_to(folder).as_posix()
        if path.is_symlink():
            raise ValueError(f"Unexpected cache link {name}")
        if path.is_dir():
            files[name + "/"] = None
        elif not path.is_file() or path.stat().st_nlink != 1:
            raise ValueError(f"Unexpected cache member {name}")
        elif name not in CONTROL:
            files[name] = digest(path)
    return files


def verify(folder, expected=None):
    if folder.is_symlink() or not folder.is_dir():
        raise ValueError("Invalid cache folder")
    files = contents(folder)
    receipt = folder/"receipt.json"
    if digest(receipt) != (folder/"receipt.sha256").read_text().strip():
        raise ValueError("Cache receipt changed")
    data = json.loads(receipt.read_bytes())
    key = data["identity"]
    if (data["format"] != "p384-worker-v1" or fingerprint(key) != folder.name
            or expected is not None and key != expected or data["files"] != files):
        raise ValueError("Cache identity or files changed")
    record, inputs = data["record"], key["inputs"]
    if (curve_of(key) != curve_of(record) or record["repo"] != inputs["repo"] or files["worker"] != record["worker_sha256"]
            or files["libcrypto.a"] != record["archive"] or files["adapter.o"] != record["adapter"]
            or record["native_inputs"] != key["context"]["native"]):
        raise ValueError("Cache worker metadata mismatch")
    if "archive" in inputs:
        from supplied import header_digest
        if (record["archive"] != inputs["archive"] or record["headers_sha256"] != inputs["headers"]
                or header_digest(folder/"include") != inputs["headers"]):
            raise ValueError("Cache supplied archive mismatch")
    elif (record["commit"] != inputs["commit"] or record.get("input_patch_sha256") != inputs["patch"]
          or (inputs.get("mode") == "import" and record["effective"]["commit"] != inputs["dependency"])
          or (inputs.get("mode") != "import" and not inputs["patch"]
              and record["effective_tree"] != inputs["tree"])):
        raise ValueError("Cache staged source mismatch")
    return data


def compile_entry(cache, dest, key, lock, side, supplied, jobs, output, lock_hash):
    with TemporaryDirectory(dir=cache, prefix=".compile-") as temp:
        work = Path(temp)
        staged = stage(lock, work/"sources", supplied, sides=(side,))
        if staged["lock_sha256"] != lock_hash:
            raise ValueError("Lock changed during staging")
        original = staged[side]
        record = deepcopy(original)
        try:
            worker = compile_worker(work, side, staged["profile"], record, jobs, curve_of(key))
        except Exception:
            log = work/(side+".log")
            if log.exists():
                shutil.copyfile(log, output/(side+".log"))
            raise
        src = work/"sources"/side
        archive = src/"libcrypto.a"
        if not key["inputs"].get("archive"):
            archive = work/("build-"+side)/ADAPTERS[record["repo"]].archive
        if environment("archive" in key["inputs"], key["inputs"]["repo"], curve_of(key)) != key["context"]:
            raise ValueError("Build environment changed during compilation")
        entry = work/"entry"
        entry.mkdir()
        if record["repo"] != "fastp":
            shutil.copytree(src/"include"/"openssl", entry/"include"/"openssl", symlinks=True)
        for path, name in [(worker,"worker"), (archive,"libcrypto.a"), (work/(side+".o"),"adapter.o"),
                           (work/(side+".log"),"build.log")]:
            path.rename(entry/name)
        for name in ("CMakeCache.txt","compile_commands.json","configdata.pm"):
            path = work/("build-"+side)/name
            if path.exists():
                path.rename(entry/name)
        for suffix in (".import.log",".patch"):
            path = work/"sources"/(side+suffix)
            if path.exists():
                path.rename(entry/("source"+suffix))
        save(entry/"receipt.json", dict(format="p384-worker-v1", identity=key, record=record,
                                        stage=original, files=contents(entry)))
        (entry/"receipt.sha256").write_text(digest(entry/"receipt.json")+"\n")
        entry.rename(dest)


def materialize(entry, data, output, side):
    record = data["record"]
    src = output/"sources"/side
    if record["repo"] != "fastp":
        shutil.copytree(entry/"include", src/"include")
    build = output/("build-"+side)
    archive = src/"libcrypto.a" if record.get("origin")=="supplied" else (
        build/ADAPTERS[record["repo"]].archive)
    archive.parent.mkdir(parents=True, exist_ok=True)
    for name, target in [("worker",output/(side+"-worker")), ("libcrypto.a",archive),
                         ("adapter.o",output/(side+".o")), ("build.log",output/(side+".log"))]:
        shutil.copy2(entry/name, target)
    for name in ("CMakeCache.txt","compile_commands.json","configdata.pm"):
        if (entry/name).exists():
            shutil.copyfile(entry/name, build/name)
    for suffix in (".import.log",".patch"):
        if (entry/("source"+suffix)).exists():
            shutil.copyfile(entry/("source"+suffix), output/"sources"/(side+suffix))
    if digest(archive)!=record["archive"] or digest(output/(side+"-worker"))!=record["worker_sha256"]:
        raise ValueError("Worker or archive changed during copy")


def cached_pair(lock, output, jobs, supplied, cache):
    if cache.is_symlink() or (cache/".lock").is_symlink():
        raise ValueError("Choose a trusted local cache without symlinks")
    cache = cache.resolve()
    cache.mkdir(parents=True, exist_ok=True)
    raw = lock.read_bytes()
    spec = json.loads(raw)
    build = dict(lock_sha256=checksum(raw), profile=spec["profile"])
    staged = build.copy()
    (output/"sources.lock.json").write_bytes(raw)
    (output/"sources").mkdir()
    usage = {}
    contexts = {}
    with exclusive(cache/".lock"):
        for side in ("left","right"):
            external = spec[side].get("origin") == "supplied"
            arm = spec[side]
            repo = (arm if external else spec["sources"][arm["source"]])["repo"]
            if (external, repo) not in contexts:
                contexts[external, repo] = environment(external, repo, curve_of(spec))
            key = identity(spec, side, contexts[external, repo])
            entry = cache/fingerprint(key)
            hit = entry.exists() or entry.is_symlink()
            if not hit:
                print(f"{side} cache miss {entry.name[:12]}. Compiling worker.", file=sys.stderr, flush=True)
                compile_entry(cache, entry, key, lock, side, supplied, jobs, output, build["lock_sha256"])
            try:
                data = verify(entry, key)
            except (OSError, KeyError, ValueError, TypeError, AttributeError) as exc:
                raise ValueError(f"Cannot verify {side} entry {entry.name}: {exc}. "
                                 "Retry with --no-cache and a new output directory.") from exc
            if hit:
                print(f"{side} cache hit {entry.name[:12]}", file=sys.stderr, flush=True)
            materialize(entry, data, output, side)
            build[side] = data["record"]
            staged[side] = data["stage"]
            usage[side] = dict(key=entry.name, hit=hit)
    if lock.read_bytes() != raw:
        raise ValueError("Source lock changed during build")
    save(output/"sources"/"stage.json", staged)
    save(output/"cache.json", usage)
    bind_workers(output, spec, build, curve_of(spec))
    save(output/"build.json", build)
    return build


def manage(args):
    root = args.cache_dir
    clean = args.operation == "clean"
    limit = getattr(args, "max_mib", 0)
    if limit < 0:
        raise ValueError("--max-mib must be nonnegative")
    info = dict(format="p384-cache-v1", directory=str(root), entries=[], skipped=[],
                verified_bytes=0, selected_bytes=0, removed_bytes=0)
    if root.is_symlink():
        raise ValueError("Choose a cache directory without a symlink")
    if not root.exists():
        return info
    if not (root/".lock").is_file() or (root/".lock").is_symlink():
        raise ValueError("Expected an existing dyno cache with .lock")
    with exclusive(root/".lock"):
        entries = []
        for entry in sorted(root.iterdir()):
            if entry.name == ".lock":
                continue
            try:
                if not re.fullmatch("[a-f0-9]{64}", entry.name):
                    raise ValueError("unknown entry")
                data = verify(entry)
                size = sum(p.stat().st_size for p in entry.rglob("*") if p.is_file())
                entries.append((entry.stat().st_mtime_ns,entry,size,data))
                info["verified_bytes"] += size
            except (KeyError, TypeError, OSError, ValueError, AttributeError):
                info["skipped"].append(entry.name)
        for _,entry,size,data in sorted(entries):
            selected = clean and info["verified_bytes"]-info["selected_bytes"] > limit*1024**2
            info["entries"].append(dict(key=entry.name,bytes=size,selected=selected))
            if selected:
                info["selected_bytes"] += size
                if args.apply:
                    if verify(entry) != data:
                        raise ValueError("Entry changed before cleanup")
                    for name in sorted(set(data["files"]) | CONTROL, reverse=True):
                        path = entry/name
                        if name.endswith("/"):
                            path.rmdir()
                        else:
                            path.unlink()
                    entry.rmdir()
                    info["removed_bytes"] += size
    return info
