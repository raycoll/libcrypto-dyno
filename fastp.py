"""Build the C implementation and benchmark adapter from crypto-notes 000002."""
import platform
import subprocess
from pathlib import Path

from local_io import ROOT, digest

NOTE = "notes/000002-fast-p521-p384"
MARKERS = {f"{NOTE}/{name}" for name in ("code/small/c/fastp.h", "bench/adapter.h", "bench/mac/small.c")}


def architecture():
    cpu = platform.machine().lower()
    if platform.system() not in ("Darwin", "Linux") or cpu not in ("arm64", "aarch64", "x86_64"):
        raise ValueError("fastp requires macOS or Linux on arm64 or x86_64")
    return "x86_64" if cpu == "x86_64" else "aarch64"


def stage_note(repo, revision, dest):
    """Read only committed build inputs, including from sparse local clones."""
    from sources import env, git
    if git(repo, "rev-parse", revision["commit"] + "^{tree}") != revision["tree"]:
        raise ValueError("fastp source tree changed")
    paths = sorted(MARKERS) + [f"{NOTE}/{p}" for p in (
        "code/small/c", "code/small/asm/abi.h", "code/small/asm/macho.inc",
        "code/small/asm/elf.inc", "examples/schnorr/shake256.h")]
    if architecture() == "aarch64":
        paths.extend(f"{NOTE}/code/parts/machine_aarch64.{i}" for i in (1, 2))
    else:
        paths.append(f"{NOTE}/code/small/asm/machine_x86_64.S")
    # git archive can materialize unrelated blobs in a partial clone.
    tree = git(repo, "ls-tree", "-r", revision["commit"], "--", *paths)
    for entry in tree.splitlines():
        info, name = entry.split("\t", 1)
        mode, kind, oid = info.split()
        if (kind != "blob" or mode not in ("100644", "100755")
                or not name.startswith(NOTE + "/") or ".." in Path(name).parts):
            raise ValueError("Expected regular files in the fastp source tree")
        path = dest / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(subprocess.check_output(["git", "-C", repo, "cat-file", "blob", oid], env=env()))


def compile_fastp(src, archive, obj, defines, run):
    note = src / NOTE
    small = note / "code/small"
    asm = small / "asm" / f"machine_{architecture()}.S"
    if architecture() == "aarch64":
        parts = note / "code/parts"
        asm.write_bytes(b"".join((parts / f"machine_aarch64.{i}").read_bytes() for i in (1, 2)))
    archive.parent.mkdir()
    flags = ["-O2", "-fno-jump-tables", "-D_DEFAULT_SOURCE", "-fPIC"]
    run("clang", *flags, "-I", small/"c", "-I", note/"examples/schnorr", "-c",
        note/"bench/mac/small.c", *sorted((small/"c").glob("*.c")), asm, cwd=archive.parent)
    run("ar", "rcs", archive, *sorted(archive.parent.glob("*.o")))
    run("clang", "-O3", "-std=c11", "-D_POSIX_C_SOURCE=200809L", "-Wall", "-Wextra", "-Werror",
        *defines, "-I", note/"bench", "-c", ROOT/"native/fastp.c", "-o", obj)
    return dict(configure=flags, assembly_sha256=digest(asm))
