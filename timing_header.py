"""Format the host and the two recorded builds without inspecting the local machine."""
from itertools import zip_longest
import re
from textwrap import wrap

from curves import curve_of
from hostinfo import display, field
from measurement import FIXTURES_PER_CYCLE, dependency


LIBRARIES = {"fastp": "fastp", "aws-lc": "AWS-LC", "boringssl": "BoringSSL",
             "openssl": "OpenSSL", "libressl": "LibreSSL"}


def operating_system(host):
    if host["os"] == "Darwin":
        version = field(host.get("version", ""), "ProductVersion")
        if version:
            return "macOS " + version
    return " ".join(filter(None, (host["os"], host.get("kernel"))))


def compiler(build):
    # For an external archive the first tool built our adapter, not libcrypto.
    tools = build.get("toolchain")
    if not tools or not tools[0] or build.get("origin") == "supplied":
        return None
    line = tools[0].splitlines()[0]
    clang = re.match(r"(Apple )?clang version (\S+)", line)
    return f"{clang[1] or ''}Clang {clang[2]}" if clang else line


def build_options(build):
    if build.get("origin") == "supplied":
        return None
    settings = build.get("settings", {})
    parts = []
    if settings.get("CMAKE_BUILD_TYPE"):
        parts.append(settings["CMAKE_BUILD_TYPE"])
    if build.get("profile") == "small" or settings.get("OPENSSL_SMALL") == "ON":
        parts.append("small")
    if settings.get("OPENSSL_NO_ASM") in ("ON", "OFF"):
        parts.append("assembly " + ("off" if settings["OPENSSL_NO_ASM"] == "ON" else "on"))
    elif settings.get("ENABLE_ASM") in ("ON", "OFF"):
        parts.append("assembly " + settings["ENABLE_ASM"].lower())
    if settings.get("FIPS") in ("ON", "OFF"):
        parts.append("FIPS " + settings["FIPS"].lower())
    if build.get("repo") == "fastp":
        return "C -O2" if "dispatch_request" in build else "C -O2, automatic dispatch"
    if settings.get("configure"):
        parts.extend(settings["configure"])
    return ", ".join(parts) or None


def revision_rows(left, right):
    builds = left, right
    names = [LIBRARIES.get(b["repo"], b["repo"]) for b in builds]
    supplied = [b.get("origin") == "supplied" for b in builds]
    same_source = names[0] == names[1] and not any(supplied)
    if not same_source:
        if all(supplied):
            yield "Headers", *names
        else:
            yield "Library", *(n + " (headers)" if s else n for n, s in zip(names, supplied))
    if not all(supplied):
        yield names[0] if same_source else "Commit", *(b.get("commit", "-")[:8] for b in builds)
    if any("dispatch_request" in b for b in builds):
        yield "Dispatch", *(b.get("dispatch_request", "-") for b in builds)
        yield "CPU mask", *(b["dispatch"].removeprefix("cpu ") if "dispatch_request" in b else "-" for b in builds)
    for label, values, size in (
        ("s2n-bignum", [dependency(b) for b in builds], 8),
        ("Patch", [b.get("input_patch_sha256") for b in builds], 12),
        ("Archive", [b.get("archive") if s else None for b, s in zip(builds, supplied)], 12),
    ):
        if any(values):
            yield label, *((v or "-")[:size] for v in values)


def comparison_rows(rows, labels, width):
    """Align identifiers under each input. Wrap long settings within their column."""
    pairs = [("", *labels), *rows]
    available = max(2, width - 16)
    first = min(max(len(a) for _, a, _ in pairs), available // 2)
    second = available - first
    for key, a, b in pairs:
        left = wrap(a, first, break_on_hyphens=False)
        right = wrap(b, second, break_on_hyphens=False)
        for i, (x, y) in enumerate(zip_longest(left, right, fillvalue="")):
            label = key if i == 0 else ""
            yield f"{label:14}{x:{first}}  {y}".rstrip()


def measurement_facts(reg):
    """Describe the recorded schedule, even when timing was selected implicitly."""
    if reg.get("suite") in ("libcrypto", "review"):
        mode = "review" if reg["suite"] == "review" else "quick"
        yield "Mode", "smoke" if reg["smoke"] else mode
    if not reg["smoke"]:
        if "rounds" in reg:
            yield "Rounds", reg["rounds"]
        counts = set(reg.get("cycles", {}).values())
        if len(counts) == 1:
            yield "Batch", f"{counts.pop() * FIXTURES_PER_CYCLE:,} calls"


def header_lines(reg, *, width=80, labels=("Before", "After"), details=()):
    host = reg["host"]
    yield curve_of(reg).label
    yield ""
    facts = [("CPU", f"{display(host, shared=True)} ({host['arch']})"), ("OS", operating_system(host))]
    rows = []
    if reg["builds"]:
        left, right = reg["builds"]["left"], reg["builds"]["right"]
        rows.extend(revision_rows(left, right))
        for label, describe in (("Compiler", compiler), ("Build", build_options)):
            a, b = describe(left), describe(right)
            if a != b:
                rows.append((label, a or "unknown", b or "unknown"))
            elif a:
                facts.append((label, a))
        if any(b.get("origin") == "supplied" for b in (left, right)):
            facts.append(("Archives", "source and build flags unknown"))
    if reg.get("execution"):
        facts.append(("Execution", "1 operation per call, sequential"))
    facts.extend(measurement_facts(reg))
    for label, value in [*facts, *details]:
        yield from wrap(str(value), width, initial_indent=f"{label:14}",
                        subsequent_indent=" " * 14, break_on_hyphens=False)
    if rows:
        yield ""
        yield from comparison_rows(rows, labels, width)
