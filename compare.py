"""Local source comparison using the same lock and capture as plan/build/run."""
import argparse
from copy import copy
from dataclasses import dataclass
import json
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import progress
from hostinfo import build_options
from providers import ADAPTERS
from readiness import HostBusy, check_lock_access
from dispatch import operands, request, worker_command

from public_inputs import resolve
from sources import git, plan, save
from suites import timing_preview, FASTP, check_api_suite, fastp_lock, timing_options, timing_output, timing_request


SIGN_EXAMPLE = "./dyno compare '../aws-lc@HEAD^' ../aws-lc@HEAD --api EVP_PKEY_sign --wait-idle 180"


class PositionalInputs(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if values and namespace.input:
            parser.error("Put the baseline before --input, or use --input for every build.")
        setattr(namespace, self.dest, values)


def arguments(sub):
    parser = sub.add_parser(
        "compare", help="compare checkouts, public reviews or static archives",
        usage="%(prog)s LEFT RIGHT [MORE ...] [options]\n       %(prog)s [BASE] --input PATH[@REF][:DISPATCH] ... [options]\n       %(prog)s --left ... --right ... [options]",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=f"""Time one call on a commit and its first parent

  {SIGN_EXAMPLE}

Two paths check the P-384 core calls. Use --bench p384 or --bench p521 for
quick timing of shared calls. Add --api NAME to time a specific call.
Use --preview to inspect inputs or --capabilities to build and list calls.
--wait-idle bounds the readiness wait after setup, not total runtime.
With three or more inputs, compare each candidate to the first input.
Use --verbose for individual pair details. For example,

  ./dyno compare --input ../aws-lc --input ../crypto-notes:auto \\
    --input ../crypto-notes:nopairs --bench p384 --preview

Use trusted builds. Git inputs exclude uncommitted edits. Public reviews
require --fetch. Static archives need matching headers.""",
        epilog="See docs/cli.md for archive inputs, patches and saved runs.")
    parser.set_defaults(action="compare", single_input=False)
    from curves import bench_option
    bench_option(parser)
    parser.add_argument("--fetch", action="store_true",
                        help="fetch public Git revisions into temporary storage, e.g. aws-lc#123, boringssl@main or boringssl:12008/2")
    cache = parser.add_mutually_exclusive_group()
    cache.add_argument("--cache-dir", type=Path, help="trusted local worker cache (positional inputs default to runs/.worker-cache-v1)")
    cache.add_argument("--no-cache", action="store_true", help="keep full build trees and bypass worker reuse")
    parser.add_argument("inputs", action=PositionalInputs, nargs="*", metavar="PATH",
                        help="DIR, DIR@REF or libcrypto.a. Compare each later input with the first")
    parser.add_argument("--input", action="append", default=[], metavar="PATH[@REF][:DISPATCH]",
                        help="repeat for each input, optionally after one baseline. "
                             "fastp dispatch choices are auto (default), noroutines, nopairs and portable")
    parser.add_argument("--bignum", metavar="DIR@REF", help="replace s2n-bignum in the only AWS-LC build")
    for side in ("left", "right"):
        group = parser.add_argument_group(side)
        choice = group.add_mutually_exclusive_group()
        choice.add_argument(f"--{side}-lib", type=Path, metavar="FILE",
                            help="user-supplied static libcrypto.a")
        group.add_argument(f"--{side}-include", type=Path, metavar="DIR",
                           help="matching include directory containing openssl/")
        choice.add_argument(f"--{side}", metavar="PROVIDER:REF",
                           help="aws-lc, boringssl, libressl or openssl followed by a local ref or SHA")
        group.add_argument(f"--{side}-path", type=Path, metavar="DIR",
                           help="local checkout or bare repository (default ../PROVIDER)")
        group.add_argument(f"--{side}-patch", type=Path, metavar="FILE",
                           help="apply a local Git diff in the isolated source build")
        group.add_argument(f"--{side}-bignum", metavar="DIR@REF",
                           help="import a local s2n-bignum revision into AWS-LC")
    parser.add_argument("--preview", action="store_true",
                        help="resolve inputs only. Omit --output and --format")
    parser.add_argument("--output", type=Path,
                        help="new directory for builds and results. Replay with ./dyno replay --from DIR")
    parser.add_argument("--capabilities", action="store_true",
                        help="build and check each input, then list supported calls without timing")
    timing_options(parser)
    parser.add_argument("--profile", choices=("default", "small"), default="default",
                        help="use small for OPENSSL_SMALL on supported source builds")
    build_options(parser)
    parser.add_argument("--host", type=Path, help="Linux label file from dyno host")
    timing_output(parser, "write JSON to stdout. For joint timing decisions use --bench, --api, "
                          "--mode quick or --mode review")


def discover_headers(archive, side):
    roots = (archive.parent, archive.parent.parent)
    options = {root / "include" for root in roots if any((root / "include/openssl" / h).is_file() for h in ("base.h","opensslv.h"))}
    if len(options) != 1:
        reason = "Multiple header trees" if options else "No adjacent header tree"
        searched = ", ".join(str(root / "include") for root in roots)
        raise ValueError(f"{reason} for {archive}. Searched {searched}. Pass --{side}-include DIR containing openssl/.")
    result = options.pop()
    print(f"{side} headers inferred at {result}. Verify they match the archive.", file=sys.stderr)
    return result


def select_inputs(args):
    from providers import identify_source
    sides = ("left", "right")
    args.public = {}
    if args.inputs:
        for side in sides:
            for suffix in ("", "_lib", "_path"):
                option = side + suffix
                if getattr(args, option) is not None:
                    flag = option.replace("_", "-")
                    raise ValueError(f"Cannot mix {args.inputs[0]!r} with --{flag}. "
                                     "Use positional inputs or name both sides.")
        if len(args.inputs) != 2:
            raise ValueError("Supply two paths or use explicit side flags.")
        for side, value in zip(sides, args.inputs):
            path, ref = Path(value), "HEAD"
            if path.is_file():
                setattr(args, side + "_lib", path)
                if getattr(args, side + "_include") is None:
                    setattr(args, side + "_include", discover_headers(path.resolve(), side))
                continue
            if not path.exists() and not (not args.fetch and "@" in value and Path(value.rpartition("@")[0]).is_dir()):
                public = resolve(value, args.fetch)
                if public:
                    if public["repo"] == "s2n-bignum":
                        raise ValueError("Select s2n-bignum with --bignum")
                    args.public[side] = public
                    setattr(args, side, public["repo"] + ":" + public["expected"])
                    continue
            if not path.is_dir() and "@" in value:
                directory, _, ref = value.rpartition("@")
                if not directory or not ref:
                    raise ValueError(f"Use DIR@REF for {side}")
                path = Path(directory)
            path = path.resolve(strict=True)
            try:
                sha = git(path, "rev-parse", "--verify", "--quiet", "--end-of-options", ref + "^{commit}")
            except subprocess.CalledProcessError as exc:
                raise ValueError(f"Cannot resolve {ref!r} in {path}. Check the checkout and local Git history.") from exc
            family = identify_source(path, sha)
            setattr(args, side, family + ":" + sha)
            setattr(args, side + "_path", path)
    if any(not getattr(args, side) and not getattr(args, side + "_lib") for side in sides):
        raise ValueError("Supply two paths, for example ./dyno compare ../libcrypto@HEAD^ ../libcrypto@HEAD --preview")
    if args.bignum is not None:
        eligible = [side for side in sides if (getattr(args, side) or "").startswith("aws-lc:")]
        if len(eligible) != 1 or args.left_bignum or args.right_bignum:
            raise ValueError("Use --left-bignum or --right-bignum to select one AWS-LC source.")
        setattr(args, eligible[0] + "_bignum", args.bignum)


def specification(args):
    args = copy(args)
    select_inputs(args)
    sources, supplied = {}, {}
    spec = dict(name="local-compare", schema_version=2, profile=args.profile, sources=sources)
    if getattr(args, "bench", None):
        spec["curve"] = args.bench
    for side in ("left", "right"):
        patch = getattr(args, side + "_patch")
        archive = getattr(args, side + "_lib")
        if archive is not None and patch is not None:
            raise ValueError(f"--{side}-patch requires source, not a supplied archive")
        include = getattr(args, side + "_include")
        if archive is not None:
            if include is None:
                raise ValueError(f"--{side}-lib requires --{side}-include DIR containing openssl/")
            if any(getattr(args, side + suffix) is not None for suffix in ("_path", "_bignum")):
                raise ValueError(f"Remove --{side}-path and --{side}-bignum for supplied archives")
            supplied[side] = (archive.resolve(strict=True), include.resolve(strict=True))
            continue
        if include is not None:
            raise ValueError(f"--{side}-include requires --{side}-lib")
        repo, _, ref = getattr(args, side).partition(":")
        if repo not in ADAPTERS or not ref:
            raise ValueError(f"Use --{side} aws-lc:REF or --{side} boringssl:REF or --{side} openssl:REF or --{side} libressl:REF")
        path = getattr(args, side + "_path") or Path("..") / repo
        sources[side] = args.public.get(side) or dict(
            repo=repo, path=str(path.resolve(strict=True)), ref=ref)
        if patch is not None:
            sources[side]["patch"] = str(patch.resolve(strict=True))
        arm = spec[side] = dict(source=side)
        if repo == "aws-lc":
            arm["bignum"] = dict(mode="vendored")
        override = getattr(args, side + "_bignum")
        if override is not None:
            directory, _, revision = override.rpartition("@")
            public = None if not args.fetch and Path(directory).is_dir() and directory else resolve(override, args.fetch)
            if repo != "aws-lc" or (public and public["repo"] != "s2n-bignum"):
                raise ValueError("Use a bignum input on an AWS-LC checkout")
            if not public and (not directory or not revision):
                raise ValueError(f"--{side}-bignum needs DIR@REF and an AWS-LC wrapper")
            key = side + "-bignum"
            sources[key] = public or dict(repo="s2n-bignum", ref=revision,
                                path=str(Path(directory).resolve(strict=True)))
            arm["bignum"] = dict(mode="import", source=key)
    if len(supplied) == 2 and args.profile != "default":
        raise ValueError("--profile applies only to source builds")
    return spec, supplied


def describe(lock, local=None):
    header = "Pinned inputs" if any("url" in x for x in lock["sources"].values()) else "Local inputs"
    if lock["sources"]:
        header += f" | build profile {lock['profile']}"
    from curves import curve_of
    lines = [header + " | " + curve_of(lock).label]
    for side in ("left", "right"):
        if lock[side].get("origin") == "supplied":
            if local:
                archive, include = local.supplied[side]
                lines.extend([f"{side:5}  archive {archive}", f"       include {include}"])
            item = lock[side]
            lines.extend([f"{side:5}  {item['repo']} (headers) | supplied archive | source and flags unknown",
                          f"       archive  {item['archive']}", f"       headers  {item['headers_sha256']}"])
            continue
        src = lock["sources"][side]
        if local and (path := local.spec["sources"][side].get("path")):
            lines.append(f"{side:5}  checkout {path}")
        ref = "" if src["ref"] == src["commit"] else f"  ({src['ref']})"
        lines.append(f"{side:5}  {src['repo']}  {src['commit']}{ref}")
        if "dispatch_request" in lock[side]:
            lines.append(f"       requested dispatch  {lock[side]['dispatch_request']}")
        if "patch_sha256" in src:
            lines.append(f"       local patch SHA-256 {src['patch_sha256']}")
        dep = lock[side].get("bignum")
        if dep:
            original = src.get("vendored_commit", "unknown")
            lines.append(f"       s2n-bignum  {original} (vendored at source commit)")
            if "source" in dep:
                pin = lock["sources"][dep["source"]]["commit"]
                lines.append(f"       s2n-bignum  {pin} (requested import)")
    return "\n".join(lines)


def baseline_pairs(inputs):
    return [[inputs[0], other] for other in inputs[1:]]


def verify_reference(first, current):
    fields = ("worker_sha256", "archive", "headers_sha256", "effective_tree", "commit",
              "input_patch_sha256", "effective", "repo", "origin", "dispatch_request", "dispatch")
    if any(first.get(k) != current.get(k) for k in fields):
        raise ValueError("The reference changed between pairs. Pin the baseline and use a private cache.")


@dataclass(frozen=True)
class PairPlan:
    name: str
    spec: dict
    supplied: dict


def resolve_pairs(args, inputs):
    """Resolve every operand before creating output directories or compiling."""
    pairs = baseline_pairs(inputs) if len(inputs) > 2 else [inputs]
    plans = []
    for index, inputs in enumerate(pairs, 1):
        pair = copy(args)
        pair.inputs = [path for path, _ in inputs]
        progress.emit("resolving", index=index, total=len(pairs))
        spec, supplied = specification(pair)
        for side, (_, mode) in zip(("left", "right"), inputs):
            if side in supplied:
                request("supplied libcrypto archive", mode)
                continue
            arm = spec[side]
            selected = request(spec["sources"][arm["source"]]["repo"], mode)
            if selected:
                arm["dispatch_request"] = selected
        plans.append(PairPlan(f"pair-{index:03}", spec, supplied))
    return plans


def freeze(pair, folder, fetch):
    path = folder / "spec.local.json"
    save(path, pair.spec)
    return plan(path, folder / "lock.json", offline=not fetch, supplied=pair.supplied)


def prepare(pair, root, locked, cache, jobs, check):
    from build import build_pair
    from interoperability import exchange

    print(describe(locked), file=sys.stderr)
    progress.emit("building", output=str(root))
    metadata = build_pair(root/"lock.json", root/"build", jobs, pair.supplied, cache=cache)
    if check:
        print("Checking interoperability", file=sys.stderr)
        progress.emit("checking")
        exchange(root/"build", root/"check.json")
    return metadata


def render_pairs(reports, preview, as_json):
    if len(reports) == 1:
        value = reports[0]["result"]
        return json.dumps(value, indent=2) if as_json else value
    if as_json:
        return json.dumps(dict(format="p384-series-v1", preview=preview, pairs=reports), indent=2)
    return "\n\n".join(row["pair"]+"\n"+row["result"] for row in reports)


def compare(args):
    from datetime import datetime, timezone
    from hostinfo import validate
    from worker_cache import DEFAULT, identity

    inputs = operands(args.inputs, args.input)
    multiple = len(inputs) > 2
    if args.capabilities and (args.preview or args.api or args.mode or args.suite):
        flags = ["--" + key for key in ("preview", "api", "mode", "suite") if getattr(args, key)]
        raise ValueError(f"Remove {', '.join(flags)} to check build capabilities, or omit --capabilities.")
    if multiple and args.no_cache:
        raise ValueError("Multiple pairs need a shared verified worker. Use --cache-dir DIR.")
    if args.jobs < 1:
        raise ValueError("jobs must be positive")
    host = validate(json.loads(args.host.read_bytes())) if args.host else None
    if args.api and args.suite and args.suite != "smoke":
        check_api_suite(args.suite)
    if len(inputs) == 1:
        raise ValueError("Supply at least two inputs. To compare one build with itself, use ./dyno run.")
    plans = resolve_pairs(args, inputs)
    types = {fastp_lock(pair.spec) for pair in plans}
    if len(types) != 1:
        raise ValueError("Put fastp first to compare it with several libraries using the same four workflows.")
    fastp = types.pop()
    suite, smoke, requested = timing_request(args, fastp=fastp)
    reference = None
    reports = []
    if args.preview:
        for pair in plans:
            with tempfile.TemporaryDirectory() as tmp:
                locked = freeze(pair, Path(tmp), args.fetch)
            key = identity(locked, "left", {})
            if reference is not None and key != reference:
                raise ValueError("The reference changed during preview. Pin the baseline.")
            reference = key
            reports.append(dict(pair=pair.name, result=locked if args.json else describe(locked, pair)))
        preview = render_pairs(reports, True, args.json)
        if args.json:
            return preview
        plan = timing_preview(suite, smoke, requested or (list(FASTP) if fastp else None))
        scope = "one build against itself | " if args.single_input else ""
        return f"Preview | {scope}{plan}\n{preview}"

    output = args.output or Path("runs") / datetime.now(timezone.utc).strftime("pair-%Y%m%dT%H%M%S%fZ")
    output = output.resolve()
    if output.exists():
        raise FileExistsError(f"Output already exists: {output}. Choose a new directory.")
    if not args.capabilities:
        check_lock_access()
    output.mkdir(parents=True, exist_ok=False)
    cache = args.cache_dir or (DEFAULT if inputs and not args.no_cache else None)
    check = args.capabilities or multiple or not smoke or args.mode or args.api
    pending = []
    for index, pair in enumerate(plans, 1):
        root = output
        if multiple:
            progress.emit("pair", index=index, total=len(plans))
            root = output/pair.name
            root.mkdir()
        pending.append((pair, root, freeze(pair, root, args.fetch)))
    records = []
    for pair, root, locked in pending:
        metadata = prepare(pair, root, locked, cache, args.jobs, check)
        current = metadata["left"]
        if reference is not None:
            verify_reference(reference, current)
        reference = current
        if args.single_input:
            verify_reference(current, metadata["right"])
        if args.capabilities:
            from build import read_workers
            from campaign import command
            from curves import pair_curve
            paths, builds = read_workers(root/"lock.json", root/"build")
            for side in (("left", "right") if not records else ("right",)):
                cmd = worker_command(paths[side], builds[side], pair_curve(builds).fixture, "check")
                if command(*cmd) != "15 fixtures passed":
                    raise ValueError(f"{side} preflight failed")
                records.append(builds[side])
    if args.capabilities:
        from capabilities import matrix, render
        data = matrix(records)
        return json.dumps(data, indent=2) if args.json else render(data)
    for index, (pair, root, _) in enumerate(pending, 1):
        try:
            result = capture_pair(args, root, host, suite, smoke, requested, multiple)
        except HostBusy as exc:
            if multiple:
                exc.series = (index, len(pending))
            raise
        reports.append(dict(pair=pair.name, result=result))
    if args.format:
        from reporting import comparison_text
        return comparison_text([item["result"] for item in reports], args.format)
    if multiple and not (args.json or args.verbose):
        from series import summary
        return summary([item["result"] for item in reports], args.columns)
    return render_pairs(reports, False, args.json)


def capture_pair(args, root, host, suite, smoke, requested, multiple):
    from build import measure
    from report import replay, ascii_report
    lock, build, capture = root / "lock.json", root / "build", root / "capture"
    print("Checking execution only" if smoke else f"Timing {suite} over 24 rounds", file=sys.stderr)
    progress.emit("measuring", output=str(capture))
    measure(lock, capture, build, smoke, args.jobs, suite, study_host=host, requested=requested, options=args)
    print(f"Saved capture in {capture}", file=sys.stderr)
    if args.format or multiple or args.mode or args.api or (not smoke and not args.json):
        from report import combined, combined_text
        data = combined(capture)
        if args.format:
            return data
        if multiple and not (args.json or args.verbose):
            reg = data["cpu"]["registration"]
            return dict(reg, cpu=data["cpu"]["results"], joint=data["joint"], exclusion=data["exclusion"])
        return data if args.json else combined_text(data, verbose=args.verbose, width=args.columns)
    result = replay(capture)
    if smoke and not args.json:
        print("Check interoperability, then time on an idle host if the check passes.", file=sys.stderr)
        commands = [
            ["check", "--build", build, "--output", root / "check.json"],
            ["run", "--pair", root, "--suite", "core", "--output", root / "measured"],
        ]
        if args.host:
            commands[1].extend(["--host", args.host.resolve()])
        for command in commands:
            print(shlex.join(["./dyno", *map(str, command)]), file=sys.stderr)
    if args.json:
        from report import warn_single
        warn_single(result)
        return result
    return ascii_report(result)


def single(args):
    """Use the same cached worker on both arms to measure repeatability."""
    plan = copy(args)
    plan.single_input = True
    plan.inputs = [args.source, args.source] if args.source is not None else []
    plan.input = [] if plan.inputs else [args.input, args.input]
    plan.fetch = plan.capabilities = plan.no_cache = False
    plan.profile = "default"
    plan.cache_dir = plan.bignum = None
    plan.action = "compare"  # Reuse the checked-pair recovery contract.
    for side in ("left", "right"):
        for suffix in ("", "_lib", "_path", "_bignum", "_patch"):
            setattr(plan, side + suffix, None)
        setattr(plan, side + "_include", args.include)
    if args.smoke and args.mode is None:
        plan.smoke = False
        plan.mode = "smoke"
    elif not (args.api or args.suite or args.mode):
        plan.mode = "quick"
    result = compare(plan)
    if args.json or args.preview or getattr(args, "format", None):
        return result
    return "One build | left and right repeat the same worker\n" + result
