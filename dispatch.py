"""Runtime choices are attached to operands before baseline pairs are formed."""
import subprocess

from fastp_contract import dispatch_rows, request, validate_dispatch
from public_inputs import review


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
