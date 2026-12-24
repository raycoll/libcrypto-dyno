"""Read one capture. Hash the exact bytes used for replay and export."""
import csv
from dataclasses import dataclass
import hashlib
import io
import json

from local_io import digest
from measurement import COLUMNS, ESTIMATOR, LEGACY, estimate, joint_verdict
from measurement import telemetry_status, validate_protocol, validate_rows
from curves import P384, curve_of, pair_curve
from suites import has_fastp, REGISTRY_SHA256, display_order, public_name, registry_digest, workload_cycles
from vectors import ORIGINAL


# Both catalogs define the same ordered workloads. Only their descriptive
# metadata differs. Recheck compatibility before accepting another digest.
def compatible_registry(digest):
    current = "f8622a8f05e0f95fddc4116a818b7bc26c1fc24db157df7b37bb73716a413ffd"
    previous = "aba5dfaf732bc7da7cbf398c4cdc56ac5f7e51eb75ef4046fca3d3b4bc74428e"
    return digest == REGISTRY_SHA256 or (REGISTRY_SHA256 == current and digest == previous)


@dataclass(frozen=True)
class Capture:
    manifest: dict
    manifest_digest: str
    registration: dict
    raw: bytes
    telemetry: list
    marker: bool
    samples: dict
    operations: list

    def clock(self, timer, operations=None, estimator=ESTIMATOR):
        if timer not in ("cpu", "wall") or estimator not in (ESTIMATOR, LEGACY):
            raise ValueError("Unknown timer or estimator")
        rows = []
        for op in self.operations:
            if operations is not None and op not in operations:
                continue
            row = dict(operation=op, api=public_name(op), verdict="Smoke only")
            if not self.registration["smoke"]:
                row.update(estimate(self.samples[timer, op], timer, estimator))
            rows.append(row)
        result = dict(registration=self.registration, manifest=self.manifest, timer=timer, results=rows)
        if estimator != LEGACY:
            result["estimator"] = estimator
        return result

    def both(self, operations=None, estimator=ESTIMATOR):
        cpu = self.clock("cpu", operations, estimator)
        wall = self.clock("wall", operations, estimator)
        peak, exclusion = None, ""
        if not self.registration["smoke"]:
            peak, exclusion = telemetry_status(self.telemetry, self.registration, self.marker)
        joint = {a["operation"]: joint_verdict(a["verdict"], b["verdict"], exclusion)
                 for a, b in zip(cpu["results"], wall["results"], strict=True)}
        return dict(cpu=cpu, wall=wall, joint=joint, exclusion=exclusion, peak_load=peak)


def load(folder, fixture):
    manifest_bytes = (folder/"manifest.json").read_bytes()
    manifest = json.loads(manifest_bytes)

    def checked(name):
        data = (folder/name).read_bytes()
        if hashlib.sha256(data).hexdigest() != manifest["sha256"][name]:
            raise ValueError(f"Evidence mismatch in {name}")
        return data

    reg = json.loads(checked("registration.json"))
    curve = curve_of(reg)
    if pair_curve(reg["builds"]) != curve:
        raise ValueError("Capture and worker curves disagree")
    from dispatch import validate_dispatch
    for build in reg["builds"].values():
        validate_dispatch(build)
        fixture_hash = build.get("native_inputs", {}).get("fixtures.tsv")
        if fixture_hash is not None and fixture_hash != reg["fixture_sha256"]:
            raise ValueError("Capture and worker fixtures disagree")
        if "defines" in build and ("-DDYNO_P521" in build["defines"]) != (curve != P384):
            raise ValueError("Worker flags disagree with the capture curve")
    if "execution" in reg and reg["execution"] != dict(operations_per_call=1, threads=1, pattern="sequential"):
        raise ValueError("Unsupported execution configuration")
    if has_fastp(reg["builds"]):
        fixture = curve.fixture
        registry_ok = reg["registry_sha256"] == registry_digest(curve, True)
        fixture_ok = reg["fixture_sha256"] == curve.corpus
    elif curve == P384:
        registry_ok = compatible_registry(reg["registry_sha256"])
        fixture_ok = reg["fixture_sha256"] in (curve.corpus, ORIGINAL)
    else:
        fixture = curve.fixture
        registry_ok = reg["registry_sha256"] == registry_digest(curve)
        fixture_ok = reg["fixture_sha256"] == curve.corpus
    present = fixture.exists() or fixture.is_symlink()
    if (not registry_ok or not fixture_ok
            or (present and digest(fixture) != curve.corpus)):
        raise ValueError("Fixture or operation registry does not match this reader")
    suite = reg.get("suite", "core")
    cycles = workload_cycles(suite, reg["builds"], reg["smoke"], reg.get("requested"))
    validate_protocol(reg, cycles)
    raw = checked("raw.csv")
    reader = csv.reader(io.StringIO(raw.decode("utf-8"), newline=""))
    if next(reader, None) != COLUMNS:
        raise ValueError("Unexpected CSV fields")
    samples = validate_rows(list(reader), cycles, reg["rounds"], reg["seed"], manifest["batches"])
    telemetry = [json.loads(line) for line in checked("host.jsonl").splitlines()]
    return Capture(manifest, hashlib.sha256(manifest_bytes).hexdigest(), reg, raw,
                   telemetry, (folder/"concurrent.local").exists(), samples, display_order(cycles, suite))
