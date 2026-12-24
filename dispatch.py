"""Runtime choices are attached to operands before baseline pairs are formed."""
import re
import subprocess

from public_inputs import review

# The small adapter's argument names and bit definitions in fastp.h (ABI 2).
PRESETS = ("auto", "noroutines", "nopairs", "portable")
TUNED, PAIRS, DIT, SB, A64, WIDE = 65536, 256, 8, 16, 4, 128


def operands(paths, explicit):
    if explicit and len(paths) > 1:
        raise ValueError("Use one positional baseline followed by --input for each candidate, "
                         "or use --input for every input.")
    inputs = [(path, None) for path in paths]
    for token in explicit:
        source, mode = token, None
        if not review(token) and ":" in token.rsplit("/", 1)[-1]:
            source, _, mode = token.rpartition(":")
        if not source or mode == "":
            raise ValueError(f"Invalid --input {token!r}. Use PATH or PATH:DISPATCH.")
        inputs.append((source, mode))
    return inputs


def request(repo, mode):
    if mode is None or mode == "default":
        return "auto" if repo == "fastp" else None
    if repo != "fastp":
        raise ValueError(f"{repo} does not support dispatch {mode!r}. Omit the suffix.")
    if mode not in PRESETS:
        raise ValueError(f"Unknown fastp dispatch {mode!r}. Choose " + ", ".join(PRESETS))
    return mode


def cpu_masks(record):
    match = re.fullmatch(r"cpu ([0-9]+) of ([0-9]+)", record["dispatch"])
    if not match:
        raise ValueError("Missing fastp CPU mask")
    return tuple(map(int, match.groups()))


def dispatch_rows(builds):
    """Show feature bits from the observed masks, not assumptions about a preset."""
    if not all(b["repo"] == "fastp" and "dispatch_request" in b for b in builds):
        return
    masks = [cpu_masks(b)[0] for b in builds]
    for name, bit in (("TUNED", TUNED), ("PAIRS", PAIRS), ("A64", A64), ("WIDE", WIDE)):
        values = ["on" if mask & bit else "off" for mask in masks]
        if len(set(values)) > 1:
            yield "FASTP_" + name, values
    yield "CPU mask", [str(mask) for mask in masks]


def validate_dispatch(record):
    """Require the observed configuration to implement the requested preset."""
    if "dispatch_request" not in record:  # Earlier captures have build-only metadata.
        return
    name = record["dispatch_request"]
    if name not in PRESETS or request(record["repo"], name) != name:
        raise ValueError("Invalid dispatch request")
    actual, available = cpu_masks(record)
    expected = {"auto": available, "noroutines": available & ~TUNED,
                "nopairs": available & ~(TUNED | PAIRS),
                "portable": available & (DIT | SB)}
    if actual != expected[name] or (name == "nopairs" and not available & PAIRS):
        raise ValueError(f"Unexpected fastp dispatch for {name!r} on this CPU")


def bind_workers(folder, spec, records, curve):
    """Probe after cache materialization. Several requests can share one binary."""
    for side in ("left", "right"):
        build = records[side]
        mode = request(build["repo"], spec[side].get("dispatch_request"))
        if mode is None:
            continue
        worker = folder / (side + "-worker")
        result = subprocess.run([worker, mode, "", curve.fixture, "dispatch"],
                                text=True, capture_output=True)
        if result.returncode:
            raise ValueError(f"{side} fastp dispatch {mode!r} unavailable on this CPU or revision. "
                             "Try auto or inspect the adapter.")
        build.update(dispatch_request=mode, dispatch=result.stdout.strip())
        validate_dispatch(build)
    left, right = records["left"], records["right"]
    if (left.get("dispatch_request") != right.get("dispatch_request")
            and left.get("repo") == right.get("repo") == "fastp"
            and left["dispatch"] == right["dispatch"]):
        raise ValueError("Both fastp presets selected the same CPU settings. Choose distinct presets.")


def worker_command(worker, build, fixture, *args):
    if build.get("repo") == "fastp":
        return [worker, build["dispatch_request"], build["dispatch"], fixture, *args]
    return [worker, fixture, *args]
