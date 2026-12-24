"""Build a pair on the local machine. Never write into an input checkout."""
import json
from providers import ADAPTERS
from dispatch import bind_workers, request, validate_dispatch
import os
import platform
import re
import shlex
import shutil
import subprocess
import sys

from suites import EXTRA, catalog
from curves import P384, P521, curve_of, pair_curve
from campaign import ROOT, collect, command, digest
from sources import git, save, stage


def doctor():
    names = ["git", "bash", "python3", "rustc", "go", "cmake", "make",
             "perl", "clang", "clang++", "nm", "size", "ar"]
    versions = {name: shutil.which(name) for name in names}
    return dict(machine=platform.machine(), system=platform.system(),
                python=sys.version, tools=versions, missing=[k for k,v in versions.items() if not v])


def native_inputs(curve=P384, repo=None):
    files = {f: digest(ROOT/"native"/f) for f in ("operations.c", "bench.rs", "extended.inc")}
    if repo == "fastp":
        files = {f: digest(ROOT/"native"/f) for f in ("fastp.c", "bench.rs")}
    files["input.h"] = digest(ROOT/"native/input.h")
    files["fixtures.tsv"] = digest(curve.fixture)  # Stable receipt key across corpus versions.
    return files


def features(src, curve):
    include = src/"include/openssl"
    headers = "\n".join((include/(h+".h")).read_text() for h in ("evp","hpke","ecdsa","ec"))
    flags = {"AWS_CHECKS":["EVP_PKEY_check","EVP_PKEY_param_check","EVP_PKEY_public_check"],
             "B_GENERATE":["EVP_pkey_ec_" + curve.name,"EVP_PKEY_generate_from_alg",
                           "EVP_PKEY_from_subject_public_key_info","EVP_PKEY_from_private_key_info"],
             "P1363":["ECDSA_sign_p1363","ECDSA_verify_p1363"],
             "ENCODE":["EC_encode_to_curve_p384_xmd_sha384_sswu"],
             "DHKEM":["EVP_hpke_p384_hkdf_sha384","EVP_kem_dhkem_p384_hkdf_sha384"]}
    if curve == P521:
        # These adapters implement P-384-specific primitives.
        del flags["DHKEM"], flags["ENCODE"]
    return ["-DDYNO_"+key for key,names in flags.items()
            if all(name+"(" in headers for name in names)]


def probe(worker, provider, log, curve):
    operations = catalog(curve)
    states = {}
    for op in EXTRA:
        if op not in operations:
            continue
        if operations[op]["scope"] not in ("both",provider):
            states[op]="different provider"
            continue
        print("Probing", op, file=log, flush=True)
        proc = subprocess.run([worker,curve.fixture,op,"2","0"],stdout=log,stderr=subprocess.PIPE,text=True)
        print(proc.stderr, file=log)
        states[op]={0:"supported",3:"not compiled"}.get(proc.returncode,"preflight failed")
        if proc.returncode and "OPERATION_NOT_SUPPORTED_FOR_THIS_KEYTYPE" in proc.stderr:
            states[op]="unsupported for EC"
    return states


def compile_worker(folder, side, profile, record, jobs, curve):
    src = folder/"sources"/side
    build = folder/("build-"+side)
    obj = folder/(side+".o")
    worker = folder/(side+"-worker")
    archive = build/ADAPTERS[record["repo"]].archive
    supplied = record.get("origin") == "supplied"
    if supplied:
        archive = src/"libcrypto.a"
    native = ROOT/"native"
    settings = dict(CMAKE_BUILD_TYPE="Release", CMAKE_EXPORT_COMPILE_COMMANDS="ON",
                    BUILD_SHARED_LIBS="OFF", OPENSSL_SMALL="ON" if profile=="small" else "OFF",
                    OPENSSL_NO_ASM="OFF", FIPS="OFF", BUILD_TESTING="ON")
    environ = dict(os.environ, CC="clang", CXX="clang++", CARGO_INCREMENTAL="0",
                   CARGO_PROFILE_DEV_DEBUG="line-tables-only", GIT_ALLOW_PROTOCOL="file")
    runtime = ["-lc++"] if platform.system()=="Darwin" else ["-lstdc++","-lpthread","-ldl","-lm"]
    # rustc places these user link arguments after its default runtime
    # libraries. Resolve outlined atomics introduced by the archive here.
    if platform.system()=="Linux" and platform.machine().lower() in ("aarch64","arm64"):
        runtime.append("-lgcc")
    adapter = ADAPTERS[record["repo"]]
    if adapter.portable and profile != "default":
        raise ValueError(f"{record['repo']} requires the default profile")
    if record["repo"] == "libressl":
        settings = dict(CMAKE_BUILD_TYPE="Release", CMAKE_EXPORT_COMPILE_COMMANDS="ON",
                        BUILD_SHARED_LIBS="OFF", ENABLE_ASM="ON")
    fastp = adapter.build_system == "fastp"
    defines = [] if fastp else (["-DDYNO_PORTABLE"] if adapter.portable else features(src, curve))
    if curve == P521:
        defines.append("-DDYNO_P521")
    with (folder/(side+".log")).open("x") as log:
        def run(*args, cwd=None):
            print(json.dumps(list(map(str,args))), file=log, flush=True)
            subprocess.run(args, cwd=cwd, check=True, env=environ, stdout=log, stderr=subprocess.STDOUT)
        if fastp:
            from fastp import compile_fastp
            settings = compile_fastp(src, archive, obj, defines, run)
        elif not supplied and adapter.build_system == "configure":
            from providers import configure_openssl
            settings = configure_openssl(src, build, jobs, run)
        elif not supplied:
            run("cmake","-G","Unix Makefiles","-S",src,"-B",build,
                *(f"-D{k}={v}" for k,v in settings.items()))
            run("cmake","--build",build,"--target","crypto","--parallel",str(jobs))
        if not fastp:
            run("clang","-O3","-std=c11","-D_POSIX_C_SOURCE=200809L","-Werror","-Wall",
            "-Wextra",*defines,"-I",src/"include","-c",native/"operations.c","-o",obj)
        run("rustc","--edition","2024","-C","opt-level=3",native/"bench.rs",
            *(["--cfg", "fastp"] if fastp else []),
            *(["--cfg", "p521"] if curve == P521 else []),
            *(x for lib in [obj,archive,*runtime] for x in ["-C",f"link-arg={lib}"]),
            "-o",worker)
        probes = {} if fastp else probe(worker, record["repo"], log, curve)
    symbols = command("nm", worker)
    defined = set(re.findall(r"^[0-9a-fA-F]+\s+[Tt]\s+_?(\w+)$", symbols, re.M))
    required = {"fastp_sign", "fastp_ecdh", "fastp_verify", "fastp_public_key"} if fastp else {"ECDSA_sign", "EC_POINT_mul"}
    if not required <= defined:
        raise ValueError("Required symbols absent from worker")
    if supplied:
        from supplied import inspect
        if inspect(archive, src/"include") != record:
            raise ValueError("Archive or headers changed during linking")
    elif not fastp and (git(src,"write-tree") != record["effective_tree"] or git(src,"diff","--name-only")):
        raise ValueError("Tracked source changed during build")
    record.update(
        curve=curve.name, probes=probes, defines=defines, native_inputs=native_inputs(curve, record["repo"]),
        link_runtime=runtime, archive=digest(archive), adapter=digest(obj),
        worker_sha256=digest(worker), object_size=worker.stat().st_size,
        section_sizes=command("size",worker).splitlines()[-1].split()[:-1],
        toolchain=[command("clang","--version").splitlines()[0],
                   command("rustc","-Vv")],
        headers={p.name:digest(p) for p in sorted((src/"include/openssl").glob("*.h"))},
        dispatch="unknown")
    if not supplied:
        record["settings"] = settings
        if fastp:
            return worker
        if adapter.build_system == "configure":
            record["toolchain"].append(command("make","--version").splitlines()[0])
            record["checksums"] = {"configdata.pm":digest(build/"configdata.pm")}
        else:
            record["toolchain"].append(command("cmake","--version").splitlines()[0])
            record["checksums"] = {f:digest(build/f) for f in ("CMakeCache.txt","compile_commands.json")}
    return worker


def build_pair(lock, folder, jobs, supplied=None, cache=None):
    spec = json.loads(lock.read_bytes())
    curve = curve_of(spec)
    if not curve.fixture.is_file() or digest(curve.fixture) != curve.corpus:
        raise ValueError(f"Restore native/{curve.fixture.name} from the same Dyno revision")
    needed = set()
    for side in ("left", "right"):
        arm = spec[side]
        external = arm.get("origin") == "supplied"
        source = arm if external else spec["sources"][arm["source"]]
        needed.update(ADAPTERS[source["repo"]].tools(external))
    tools = doctor()
    tools["missing"] = sorted(needed.intersection(tools["missing"]))
    if tools["missing"]:
        raise ValueError("Install required tools: " + ", ".join(tools["missing"]))
    if jobs < 1:
        raise ValueError("jobs must be positive")
    folder.mkdir(exist_ok=False,parents=True)
    if cache is not None:
        from worker_cache import cached_pair
        return cached_pair(lock,folder,jobs,supplied,cache)
    staged=stage(lock,folder/"sources",supplied)
    shutil.copyfile(lock,folder/"sources.lock.json")
    if digest(folder/"sources.lock.json") != staged["lock_sha256"]:
        raise ValueError("Lock changed during staging")
    for side in ("left","right"):
        print(f"Building {side} side. See {side}.log",file=sys.stderr)
        compile_worker(folder,side,staged["profile"],staged[side],jobs,curve)
    bind_workers(folder, spec, staged, curve)
    save(folder/"build.json",staged)
    return staged


def read_workers(lock, build_dir, sides=("left", "right")):
    built=json.loads((build_dir/"build.json").read_bytes())
    if built["lock_sha256"]!=digest(lock):
        raise ValueError("Stale build. Supply the matching lock or build in a fresh directory.")
    spec = json.loads(lock.read_bytes())
    curve = curve_of(spec)
    if curve != pair_curve(built):
        raise ValueError("Worker curve differs from the lock. Rebuild the pair.")
    paths={}
    records={}
    for side in sides:
        worker=build_dir/(side+"-worker")
        record=built[side]
        if record["native_inputs"] != native_inputs(curve, record["repo"]):
            raise ValueError("Worker source or fixtures changed. Rebuild in a new directory.")
        if digest(worker)!=record["worker_sha256"]:
            raise ValueError(f"{side} worker changed after compilation. Preserve the build "
                             "for inspection and rebuild in a fresh directory.")
        if record.get("dispatch_request") != request(record["repo"], spec[side].get("dispatch_request")):
            raise ValueError(f"Wrong dispatch for {side}. Rebuild the pair.")
        validate_dispatch(record)
        paths[side]=worker.resolve()
        records[side]=dict(record, lock_sha256=built["lock_sha256"], profile=record.get("profile",built["profile"]))
    return paths, records


def measure(lock, output, build_dir, smoke, jobs, suite="core", study_host=None, requested=None, options=None):
    if build_dir is None:
        from readiness import check_lock_access
        check_lock_access()
        build_dir=output.with_name(output.name+".build")
        build_pair(lock,build_dir,jobs)
    paths, records = read_workers(lock, build_dir)
    if not smoke and options and (options.action == "compare" or options.pair is not None):
        from interoperability import verify_receipt
        receipt = lock.parent/"check.json"
        if not receipt.is_file():
            check = shlex.join(["./dyno", "check", "--build", str(build_dir), "--output", str(receipt)])
            raise ValueError(f"Missing interoperability receipt. Run {check} before timing.")
        verify_receipt(json.loads(receipt.read_bytes()), records)
    from readiness import HostBusy, LockAccessError
    try:
        collect(output, paths, records, smoke, suite, study_host=study_host, requested=requested,
                wait_idle=options.wait_idle if options else None)
    except (HostBusy, KeyboardInterrupt, LockAccessError) as exc:
        if not options or (smoke and not isinstance(exc, LockAccessError)):
            raise
        retry = output
        number = 1
        while retry.exists():
            retry = output.with_name(f"{output.name}-retry-{number}")
            number += 1
        command = ["./dyno", "run"]
        if options.action == "compare" or options.pair is not None:
            command.extend(["--pair", str(lock.parent.resolve())])
        else:
            command.extend(["--lock", str(lock.resolve()), "--build-dir", str(build_dir.resolve())])
        command.extend(["--output", str(retry.resolve()), "--wait-idle", str(options.wait_idle or 60)])
        if smoke:
            command.extend(["--mode", "smoke"])
        elif options.mode:
            command.extend(["--mode", options.mode])
        else:
            command.extend(["--suite", suite])
        for key in requested or []:
            command.extend(["--api", key])
        if options.host:
            command.extend(["--host", str(options.host.resolve())])
        if options.json:
            command.append("--json")
        elif getattr(options, "format", None):
            command.extend(["--format", options.format])
        elif getattr(options, "verbose", False):
            command.append("--verbose")
        if isinstance(exc, LockAccessError):
            raise LockAccessError(f"{exc} After fixing access, reuse this build with "
                                  f"{shlex.join(command)}") from exc
        cause = HostBusy("interrupted" if isinstance(exc, KeyboardInterrupt) else str(exc))
        cause.command = command
        cause.capture = output if output.exists() else None
        cause.wait_idle = options.wait_idle or 60
        cause.interrupted = isinstance(exc, KeyboardInterrupt)
        raise cause from exc
