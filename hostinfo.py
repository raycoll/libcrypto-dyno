"""Observe host capacity, placement and optional platform telemetry."""
import argparse
import json
import os
from pathlib import Path
import platform
import re
import secrets
import subprocess
import time

FIELDS = {"label":r"[0-9a-f]{16}", "image":r"ami-(?:[0-9a-f]{8}|[0-9a-f]{17})",
          "region":r"[a-z]{2}(?:-[a-z]+){1,3}-[0-9]+",
          "instance_type":r"[a-z][0-9][a-z0-9-]*\.[a-z0-9-]+"}
CLOUD = {"image","region","instance_type"}
FEATURES = {"adx","bmi2","avx","avx2","avx512f","avx512ifma","aes","pclmulqdq","sha_ni","asimd",
            "sha1","sha2","sha3","sha512","pmull","sve","sve2","atomics","ssse3"}


def validate(note):
    if not isinstance(note,dict) or set(note) not in ({"label"}, {"label"} | CLOUD):
        raise ValueError("Use a random label and either all three EC2 fields or none")
    for key,pattern in FIELDS.items():
        if key in note and (not isinstance(note[key],str) or not re.fullmatch(pattern,note[key])):
            raise ValueError("Invalid host field " + key)
    return dict(note)


def field(inventory, name):
    for line in inventory.splitlines():
        k, sep, v = line.partition(":")
        if sep and name == k.strip():
            return v.strip()
    return ""


def cpu_label(inventory, arch):
    model = field(inventory, "Model name")
    if model.lower() in ("","-","unknown","n/a"):
        vendor = field(inventory, "Vendor ID")
        return ((vendor + " " if vendor and vendor != "-" else "") + arch + " (model unknown)")
    return model


def display(host, *, shared=False):
    cpu = host.get("machdep.cpu.brand_string", host.get("cpu","unknown"))
    if "study_host" not in host:
        return cpu
    note = validate(host["study_host"])
    fields = ("instance_type",) if shared else ("instance_type", "image", "region", "label")
    tags = [note[k] for k in fields if k in note]
    return " ".join([cpu,*tags])


def public_cpu(name):
    # An Intel model may end with a clock. Retain all other privacy checks.
    return re.sub(r" @ (?=[0-9]+(?:\.[0-9]+)?[GM]Hz$)", " at ", name)


def sys_value(cpu, relative, pattern):
    try:
        value = (Path("/sys/devices/system/cpu") / f"cpu{cpu}" / relative).read_text().strip()
    except OSError:
        return "unknown"
    return value if re.fullmatch(pattern,value) else "unknown"


def linux(arch, note=None):
    inventory = optional_command("lscpu")
    allowed = affinity()
    cpu = allowed[0] if len(allowed) == 1 else None
    flags = set(field(inventory,"Flags").lower().split())
    host = dict(cpu=cpu_label(inventory,arch), cpu_inventory=inventory, allowed_cpus=allowed,
                placement="allowed CPUs " + ",".join(map(str,allowed)) if allowed else "unknown",
                cpu_features=sorted(FEATURES & flags),
                thread_clock_ns=round(time.clock_getres(time.CLOCK_THREAD_CPUTIME_ID)*1e9),
                smt_siblings="unknown", governor="unknown")
    try:
        memory = field(Path("/proc/meminfo").read_text(), "MemTotal")
    except OSError:
        memory = ""
    if re.fullmatch(r"[0-9]+\s+kB",memory):
        host["hw.memsize"] = int(memory.split()[0])*1024
    if not inventory:
        host.pop("cpu_features")
    if cpu is not None:
        host["smt_siblings"] = sys_value(cpu,"topology/thread_siblings_list",r"[0-9,-]+")
        host["governor"] = sys_value(cpu,"cpufreq/scaling_governor",r"[a-z0-9_-]+")
    if note is not None:
        host["study_host"] = validate(note)
    return host


def cpu_quota():
    """Read a Linux cgroup v2 quota when visible, including ancestor limits."""
    if platform.system() != "Linux":
        return None
    root = Path("/sys/fs/cgroup")
    group = root
    try:
        for line in Path("/proc/self/cgroup").read_text().splitlines():
            if line.startswith("0::/") and ".." not in Path(line[4:]).parts:
                group = root / line[4:].lstrip("/")
                break
    except OSError:
        pass
    limits = []
    while group == root or root in group.parents:
        try:
            quota, period = (group / "cpu.max").read_text().split()
            if quota != "max" and int(period) > 0 and int(quota) > 0:
                limits.append(max(1, int(quota) // int(period)))
        except (OSError, ValueError):
            pass
        group = group.parent
    return min(limits, default=None)


def affinity():
    try:
        return sorted(os.sched_getaffinity(0))
    except (AttributeError, OSError):
        return []


def build_jobs():
    logical = os.cpu_count() or 1
    return min(8, logical, len(affinity()) or logical, cpu_quota() or logical)


def build_options(parser):
    parser.add_argument("--jobs", type=int, default=None,
                        help="parallel build jobs per library (default up to 8, limited by available CPUs)")


def optional_command(*args):
    try:
        return subprocess.check_output(args, text=True, stderr=subprocess.DEVNULL,
                                       env=dict(os.environ, LC_ALL="C")).strip()
    except (OSError, subprocess.CalledProcessError):
        return ""


def thermal_reading(host):
    return optional_command("pmset", "-g", "therm") if host["os"] == "Darwin" else ""


def observe(study_host=None):
    system = platform.system()
    if study_host is not None and system != "Linux":
        raise ValueError("Host labels require Linux")
    host = dict(os=system, kernel=platform.release(), arch=platform.machine(),
                logical=os.cpu_count(), placement="OS-selected")
    if system == "Darwin":
        for name in ("hw.model", "hw.memsize", "hw.physicalcpu", "machdep.cpu.brand_string",
                     "hw.perflevel0.name", "hw.perflevel0.physicalcpu", "hw.perflevel1.name",
                     "hw.perflevel1.physicalcpu"):
            host[name] = optional_command("sysctl", "-n", name) or "unknown"
        host["version"] = optional_command("sw_vers")
    elif system == "Linux":
        host.update(linux(host["arch"], study_host))
    else:
        raise ValueError("Native measurements require macOS or Linux")
    return host


def main():
    cli = argparse.ArgumentParser(prog="./dyno host", description=__doc__)
    cli.add_argument("--output",type=Path,help="save a fresh random label for this host")
    for name in sorted(CLOUD):
        cli.add_argument("--"+name.replace("_","-"))
    args = cli.parse_args()
    try:
        note = {k:getattr(args,k) for k in CLOUD if getattr(args,k) is not None}
        if note and not args.output:
            raise ValueError("Use --output to save the operator-supplied host label")
        if args.output:
            note = validate(dict(note,label=secrets.token_hex(8)))
        if platform.system() != "Linux":
            raise ValueError("Run on the native Linux host")
        result = linux(platform.machine(),note or None)
        result.pop("cpu_inventory")
        result.update(os="Linux",arch=platform.machine(),kernel=platform.release())
        if args.output:
            with args.output.open("x") as fp:
                json.dump(note,fp,sort_keys=True,indent=2)
                fp.write("\n")
        print(json.dumps(result,sort_keys=True,indent=2))
    except (OSError,ValueError,subprocess.CalledProcessError) as exc:
        cli.error(str(exc))


if __name__ == "__main__":
    main()
