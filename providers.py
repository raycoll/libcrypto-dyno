"""Library family identification and build layout. Never guess from path names."""
from dataclasses import dataclass
import re


@dataclass(frozen=True)
class Adapter:
    archive: str
    build_system: str = "cmake"
    portable: bool = False
    extra_tools: tuple = ("cmake", "go", "clang++")

    def tools(self, supplied):
        common = {"rustc", "clang", "nm", "size"}
        if self.build_system == "fastp":
            return common.union(("git", "ar"))
        if supplied:
            return common
        return common.union(("make", "git", "perl", "bash"), self.extra_tools)



ADAPTERS = {
    "fastp": Adapter("libfastp.a", "fastp"),
    "aws-lc": Adapter("crypto/libcrypto.a"),
    "boringssl": Adapter("libcrypto.a"),
    "libressl": Adapter("crypto/libcrypto.a", portable=True, extra_tools=("cmake",)),
    "openssl": Adapter("libcrypto.a", "configure", True, ()),
}


def family(base="", version=""):
    markers = {"AWSLC": "aws-lc", "BORINGSSL": "boringssl"}
    found = {markers[x] for x in re.findall(
        r"^\s*#\s*define\s+OPENSSL_IS_(AWSLC|BORINGSSL)\b", base, re.M)}
    if re.search(r"^\s*#\s*define\s+OPENSSL_VERSION_MAJOR\s+3\b", version, re.M):
        found.add("openssl")
    if re.search(r"^\s*#\s*define\s+LIBRESSL_VERSION_NUMBER\b", version, re.M):
        found.add("libressl")
    if len(found) != 1:
        raise ValueError("Expected unambiguous AWS-LC, BoringSSL, LibreSSL or OpenSSL 3 headers")
    return found.pop()


def identify_source(path, sha):
    from sources import git
    from fastp import MARKERS
    names = set(git(path, "ls-tree", "-r", "--name-only", sha, "--",
                    "include/openssl/base.h", "VERSION.dat", "Configure", "include/openssl/opensslv.h",
                    *sorted(MARKERS)).splitlines())
    if MARKERS <= names:
        return "fastp"
    def read(name):
        return git(path, "show", sha + ":" + name) if name in names else ""

    base = read("include/openssl/base.h")
    version = read("include/openssl/opensslv.h")
    if {"VERSION.dat", "Configure"} <= names:
        if "MAJOR=3" not in read("VERSION.dat").splitlines():
            raise ValueError("Only OpenSSL 3 source builds are supported")
        version += "\n#define OPENSSL_VERSION_MAJOR 3"
    return family(base, version)


def identify_headers(include):
    root = include/"openssl"
    def text(name):
        path = root/name
        return path.read_text() if path.is_file() else ""
    return family(text("base.h"), text("opensslv.h"))


def configure_openssl(src, build, jobs, run):
    flags = ["no-shared", "no-tests", "no-module", "-O3"]
    build.mkdir()
    run("perl", "./Configure", *flags, cwd=src)
    run("make", "-j", str(jobs), "build_generated", cwd=src)
    run("make", "-j", str(jobs), "libcrypto.a", cwd=src)
    (src/"libcrypto.a").rename(build/"libcrypto.a")
    (build/"configdata.pm").write_bytes((src/"configdata.pm").read_bytes())
    return dict(configure=flags, CC="clang")
