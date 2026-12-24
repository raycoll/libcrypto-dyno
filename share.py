"""Produce a portable evidence-only directory. Never include source or build logs."""
import json
from pathlib import Path
import re
from evidence import load
from measurement import concurrent, dependency
from hostinfo import FEATURES, public_cpu, validate
from local_io import FIXTURE, digest

SAFE_HOST = {"arch","allowed_cpus","logical","hw.memsize","kernel","os","hw.model","hw.physicalcpu",
             "hw.perflevel0.name","hw.perflevel1.name","hw.perflevel0.physicalcpu",
             "hw.perflevel1.physicalcpu","machdep.cpu.brand_string","placement","version"}
SAFE_BUILD = {"curve","origin","headers_sha256","link_runtime","s2n_commit","input_patch_sha256",
              "probes","defines","native_inputs","repo","commit","tree","vendor_tree",
              "archive","adapter","section_sizes",
              "object_size","worker_sha256","preflight","profile","harness","dispatch","dispatch_request",
              "effective_tree","lock_sha256","importer_sha256","original_tree","patch_sha256",
              "checksums","headers","toolchain","size","flags","settings"}
SAFE_RUN = {"load_policy","execution","curve","start_load","requested","suite","version","registered","primary","smoke","rounds","cycles","seed","controls",
            "margin","bootstrap","block","fixture_sha256","collector_sha256",
            "registry_sha256","source"}


def select(obj, allowed):
    return {k:v for k,v in obj.items() if k in allowed}


def write_public(path, data):
    text=json.dumps(data,indent=2,sort_keys=True)
    if re.search(r'(/Users/|/home/|/private/|/tmp/|://|arn:aws:|@)',text):
        raise ValueError("Review possible private identifiers in " + path.name)
    path.write_text(text+"\n")


def export(folder, output):
    capture = load(folder, FIXTURE)
    reg = capture.registration
    excluded = concurrent(reg, capture.marker)
    public=select(reg, SAFE_RUN)
    public["host"]=select(reg["host"], SAFE_HOST)
    brand = "machdep.cpu.brand_string"
    if brand in public["host"]:
        public["host"][brand] = public_cpu(public["host"][brand])
    if reg["host"]["os"] == "Linux":
        linux=reg["host"]
        cpu=public_cpu(linux.get("cpu","unknown"))
        if "study_host" in linux:
            public["host"]["study_host"]=validate(linux["study_host"])
        if "cpu_features" in linux:
            public["host"]["cpu_features"]=sorted(FEATURES.intersection(linux["cpu_features"]))
        if isinstance(linux.get("thread_clock_ns"),int):
            public["host"]["thread_clock_ns"]=linux["thread_clock_ns"]
        for key,pattern in (("governor",r"[a-z0-9_-]{1,32}"),("smt_siblings",r"(?:unknown|[0-9,-]+)")):
            if key in linux and re.fullmatch(pattern,linux[key]):
                public["host"][key]=linux[key]
        if len(cpu)<=160 and cpu.isprintable():
            public["host"]["cpu"]=cpu
    if excluded:
        public["concurrent"]=True
    public["builds"]={}
    for side, data in reg["builds"].items():
        item=select(data, SAFE_BUILD)
        pin = dependency(data)
        if pin:
            item["s2n_commit"] = pin
        public["builds"][side]=item
    output.mkdir(parents=True,exist_ok=False)
    write_public(output/"registration.json",public)
    (output/"raw.csv").write_bytes(capture.raw)
    with (output/"host.jsonl").open("x") as fp:
        for entry in capture.telemetry:
            print(json.dumps(select(entry,{"round","utc","load","throttled"})),file=fp)
    manifest = select(capture.manifest, {"finished","batches"})
    manifest["original_manifest_sha256"] = capture.manifest_digest
    manifest["sha256"]={n:digest(output/n) for n in ("registration.json","raw.csv","host.jsonl")}
    write_public(output/"manifest.json",manifest)
    # Equal samples, schedule and telemetry imply identical paired estimates.
    exported = load(output, FIXTURE)
    if (exported.raw != capture.raw or exported.operations != capture.operations
            or concurrent(exported.registration, exported.marker) != excluded
            or exported.both(set())["exclusion"] != capture.both(set())["exclusion"]):
        raise ValueError("Export changed the measurements or exclusions")
    return manifest
