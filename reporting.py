"""Render one set of joint decisions for people and automated callers."""
from curves import curve_of, bench_option, curve_title
from report import comparison_lines, decision_line, timing_summary, timing_change
from timing_header import header_lines
from measurement import ESTIMATOR, LEGACY, ROUNDS, change_percent, saving
import csv
import io
import hashlib
import shutil
import tempfile
import zipfile
import json
from pathlib import Path
import sys

from hostinfo import display
from report import dependency, identify
from results import QueryError, discover, identity
from suites import timing_boundary, display_name


def arguments(sub):
    p = sub.add_parser("report", help="format completed local captures",
        description="Print an ASCII table or use --format slack for a pasteable code block. "
                    "Bundles include every workload in each session. "
                    "Select sessions with --from DIR and omit --api for bundles.")
    p.set_defaults(action="report")
    bench_option(p, filtering=True)
    p.add_argument("--from", dest="folder", required=True, type=Path)
    p.add_argument("--format", choices=("ascii", "markdown", "github", "slack", "csv", "json", "html", "bundle"),
                   default="ascii")
    p.add_argument("--public", action="store_true", help="with --format bundle, write a local ZIP for review (requires --output)")
    p.add_argument("--api", help="workload ID or C name (except bundles)")
    p.add_argument("--output", type=Path, help="write a new file instead of stdout")


def observations(session):
    for cpu, wall in zip(session["cpu"], session["wall"], strict=True):
        op = cpu["operation"]
        decision = session["joint"][op]
        row = dict(operation=op, api=cpu["api"], decision=decision,
                   cpu_saved_percent=None, cpu_change_percent=None, boundary=timing_boundary(op, curve_of(session)))
        if not session["smoke"]:
            row["cpu_change_percent"] = change_percent(decision, cpu["intervals"]["cross"][1])
            row["cpu_saved_percent"] = saving(decision, cpu["intervals"]["cross"][1])
            for name, result in (("cpu",cpu), ("wall",wall)):
                row[name+"_left_us"], row[name+"_right_us"] = result["us"]
                for arm in ("cross","left_self","right_self"):
                    for key, value in zip(("low","ratio","high"),result["intervals"][arm],strict=True):
                        row[f"{name}_{arm}_{key}"] = value
        yield row


def describe(session):
    host = session["host"]
    info = {k:session[k] for k in ("raw_sha256","registered","suite","smoke","exclusion","peak_load")}
    info.update(curve=curve_of(session).name, estimator=session["estimator"], cpu=display(host), arch=host["arch"], os=host["os"],
                kernel=host.get("kernel"), logical=host.get("logical"),
                memory_bytes=host.get("hw.memsize"), placement=host.get("placement"))
    if session.get("execution"):
        info.update(session["execution"])
    for side in ("left","right"):
        b = session["builds"][side]
        for key in ("repo","origin","commit","input_patch_sha256","effective_tree","profile",
                    "headers_sha256","worker_sha256","archive","object_size"):
            info[f"{side}_{key}"] = b.get(key)
        if "dispatch_request" in b:
            info[side+"_dispatch_request"] = b["dispatch_request"]
            info[side+"_dispatch"] = b["dispatch"]
        info[side+"_s2n"] = dependency(b) or None
        # For a supplied archive this toolchain compiled only the adapter.
        tools = [] if b.get("origin") == "supplied" else b.get("toolchain", [])
        info[side+"_compiler"] = tools[0].splitlines()[0] if tools else None
        info[side+"_links"] = ""  # Reserved for verified public URLs.
    return dict(info, observations=list(observations(session)))


def table(reports):
    rows = []
    for report in reports:
        context = {k:v for k,v in report.items() if k != "observations"}
        rows.extend(dict(context, **row) for row in report["observations"])
    buf = io.StringIO()
    columns = list(dict.fromkeys(k for row in rows for k in row))
    writer = csv.DictWriter(buf, fieldnames=columns, lineterminator="\n")
    writer.writeheader()
    for row in rows:
        writer.writerow({k: "'"+v if isinstance(v,str) and v.lstrip().startswith(("=","+","-","@"))
                         else v for k,v in row.items()})
    return buf.getvalue()


def summary(session):
    if session["smoke"]:
        return "Execution check only"
    if session["exclusion"]:
        return "EXCLUDED | " + session["exclusion"] + " | diagnostic times only"
    if len(session["joint"]) == 1:
        row, = session["cpu"]
        return decision_line(row, session["joint"][row["operation"]])
    return timing_summary(session["joint"].values())


def report_estimator(sessions):
    methods = {s["estimator"] for s in sessions}
    if len(methods) != 1:
        raise QueryError("Render each estimator separately. Choose one group with --from DIR.")
    return methods.pop()


def session_lines(session, *, multiple, width):
    rows = session["cpu"]
    details = []
    if identity(session["builds"]["left"]) == identity(session["builds"]["right"]):
        details.append(("Comparison", "same build against itself"))
    if session["estimator"] != ESTIMATOR and not session["smoke"]:
        details.append(("Estimator", session["estimator"]))
    if multiple:
        details.extend([("Captured", session["registered"]), ("Sample ID", session["raw_sha256"][:12])])
    if session["smoke"]:
        yield from header_lines(session, width=width, details=details)
        yield ""
        yield "Execution check only, no timings"
        yield from (display_name(row["operation"]) for row in rows)
        return
    # All timed captures pass the v2 round-count check during discovery.
    reg = dict(session, rounds=session.get("rounds", ROUNDS))
    yield from comparison_lines(reg, rows, session["joint"], session["exclusion"],
                                width=width, details=details)


def comparison_text(comparisons, fmt):
    """Project verified live or replayed results onto the same view as report."""
    sessions = []
    for data in comparisons:
        cpu = data["cpu"]
        sessions.append(dict(cpu["registration"], cpu=cpu["results"],
                             estimator=cpu.get("estimator", LEGACY), joint=data["joint"],
                             exclusion=data["exclusion"]))
    return plain_report(sessions, fmt, 80, grouped=len(sessions) > 1)


def display_session(session):
    """Omit free-form build arguments from copyable text."""
    builds = {}
    for side, build in session["builds"].items():
        settings = build.get("settings", {}).copy()
        if settings.get("configure"):
            settings["configure"] = ["custom configure flags omitted"]
        item = dict(build, settings=settings)
        tools = item.get("toolchain")
        if tools and tools[0] and ("/" in tools[0].splitlines()[0] or "\\" in tools[0].splitlines()[0]):
            item["toolchain"] = ["custom compiler"]
        builds[side] = item
    return dict(session, builds=builds)


def plain_report(sessions, fmt, width, *, grouped=False):
    from series import summary as series_summary
    if fmt == "slack" and any(not s["smoke"] for s in sessions):
        report_estimator(sessions)
    sessions = [display_session(s) for s in sessions]
    if grouped:
        sections = [series_summary(sessions, width)]
    else:
        sections = ["\n".join(session_lines(s, multiple=len(sessions) > 1, width=width))
                    for s in sessions]
    if fmt == "slack":
        sections = ["```\n" + text.replace("```", "` ` `") + "\n```" for text in sections]
    return "\n\n".join(sections).encode("ascii", "backslashreplace").decode()


def text_report(sessions, reports, fmt, *, width=80):
    timed = any(not session["smoke"] for session in sessions)
    title = curve_title(sessions) + (" operation timings" if timed else " execution checks (no timing)")
    lines = ["## " + title]
    if timed:
        lines.append(f"Median thread CPU time | {report_estimator(sessions)} | CPU and wall time must agree on the change")
        if any(status in ("left", "right") for s in sessions for status in s["joint"].values()):
            lines.append("Percentages show the change in right CPU time relative to left.")
    for session, info in zip(sessions, reports, strict=True):
        rows = info["observations"]
        show_heading = len(sessions) > 1 if info["smoke"] else len(rows) != 1
        lines.append("")
        if show_heading or session["exclusion"]:
            lines.append("### " + summary(session))
        host = f"{info['cpu']} | {info['arch']} | {info['os']} {info['kernel'] or ''}"
        if info["logical"]:
            host += f" | {info['logical']} logical CPUs"
        details = [f"{info['registered']} | {info['suite']} | raw.csv SHA-256 prefix {info['raw_sha256'][:12]}",host]
        if len(sessions) > 1:
            details[0] = curve_of(session).label + " | " + details[0]
        if info["peak_load"] is not None:
            details.append(f"Peak one-minute load {info['peak_load']:.2f}")
        for side in ("left","right"):
            build = session["builds"][side]
            details.append(f"{side:5} {identify(build)} | {build.get('profile','unknown')}")
        compilers = dict.fromkeys(info[side+"_compiler"] for side in ("left","right"))
        details.extend(c for c in compilers if c)
        lines.extend("- " + line for line in details)
        lines.append("")
        if not info["smoke"]:
            lines.extend(["| Operation | Left CPU us/call | Right CPU us/call | Paired left/right (95%) | Change |",
                          "|---|---:|---:|---:|---|"])
        for row in rows:
            api = display_name(row["operation"])
            if info["smoke"]:
                lines.append(f"- `{api}`")
                continue
            a, b = f"{row['cpu_left_us']:.3f}", f"{row['cpu_right_us']:.3f}"
            interval = (f"{row['cpu_cross_ratio']:.3f} [{row['cpu_cross_low']:.3f}, "
                        f"{row['cpu_cross_high']:.3f}]")
            label = timing_change(row["decision"], row["cpu_cross_ratio"])
            lines.append(f"| `{api}` | {a} | {b} | {interval} | {label} |")
    lines.extend(["","Build IDs do not establish runtime dispatch or proof coverage."])
    lines.extend(["", "Inspect one operation with ./dyno explain ID --from CAPTURE"])
    if timed:
        lines.append("For wall times and same-build checks, run ./dyno report --from CAPTURE --format csv")
    return "\n".join(lines)


def render(sessions, fmt, *, width=80):
    if fmt in ("ascii", "slack"):
        return plain_report(sessions, fmt, width)
    if fmt == "html":
        from result_paper import render_paper
        return render_paper(sessions)
    reports = [describe(s) for s in sessions]
    if fmt == "json":
        return json.dumps(dict(schema_version=1, sessions=reports), indent=2, allow_nan=False)
    if fmt == "csv":
        return table(reports)
    return text_report(sessions, reports, fmt, width=width)


def bundle(folder, output, curve_filter=None):
    from share import export
    # Construct reports solely from sanitized exports, never the private source tree.
    with tempfile.TemporaryDirectory(dir=output.parent) as work:
        root = Path(work)
        sources = discover(folder, None, None, curve_filter=curve_filter)
        for index, source in enumerate(sources, 1):
            export(Path(source["paths"][0]), root/"sessions"/f"session-{index:04}")
        sessions = discover(root/"sessions", None, None, estimates=True)
        for original, public in zip(sources, sessions, strict=True):
            for key in ("curve", "estimator", "raw_sha256", "exclusion", "peak_load", "registered", "operations"):
                if original[key] != public[key]:
                    raise ValueError("Export changed " + key)
        formats = {"ascii":"txt", "markdown":"md", "csv":"csv", "json":"json"}
        if any(not s["smoke"] for s in sessions):
            formats["html"] = "html"
        for fmt, ext in formats.items():
            (root/("report."+ext)).write_text(render(sessions, fmt).rstrip("\n")+"\n", encoding="utf-8")
        version = Path(__file__).with_name("VERSION").read_text().strip()
        (root/"README.txt").write_text(
            f"{curve_title(sessions)} benchmark results\n\n"
            f"Replay with libcrypto-dyno {version}. Check the version with ./dyno --version.\n"
            "From the Dyno directory, adjust ../evidence to the extracted folder.\n\n"
            "./dyno report --from ../evidence/sessions --format ascii\n"
            "./dyno replay --from ../evidence/sessions/session-0001 --timer both --estimator paired-v3 --json\n\n"
            "Replay uses saved samples. No library builds are required.\n"
            "Verify the ZIP digest independently and check SHA256SUMS after extraction.\n"
            "Before sharing, review host details, commit visibility and distribution rights.\n")
        files = sorted(p for p in root.rglob("*") if p.is_file())
        checksums = root / "SHA256SUMS"
        checksums.write_text("".join(
            hashlib.sha256(f.read_bytes()).hexdigest()+"  "+f.relative_to(root).as_posix()+"\n"
            for f in files))
        archive = root/"bundle.zip"
        with zipfile.ZipFile(archive, "x", compression=zipfile.ZIP_DEFLATED) as z:
            for f in [*files, checksums]:
                z.write(f, f.relative_to(root).as_posix())
        with archive.open("rb") as src, output.open("xb") as dest:
            shutil.copyfileobj(src, dest)
    print(f"Saved {output}. Review host details, commit visibility and distribution rights before sharing.",
          file=sys.stderr)


def run(args):
    if args.output and args.output.exists():
        raise FileExistsError(args.output)
    if args.format == "bundle":
        if not args.public or not args.output or args.api is not None:
            raise QueryError("Use --format bundle --public --output FILE with complete sessions. Every workload in each selected session is included. Narrow --from instead of --api.")
        return bundle(args.folder, args.output, args.bench)
    if args.public:
        raise QueryError("Remove --public for a report, or use --format bundle --public --output FILE for a local ZIP.")
    plain = args.format in ("ascii", "slack")
    sessions = discover(args.folder, args.api, None, estimates=True, curve_filter=args.bench,
                        include_schedule=plain)
    width = args.columns if args.format == "ascii" and not args.output else 80
    if plain:
        from series import saved_series
        text = plain_report(sessions, args.format, width, grouped=saved_series(args.folder, sessions))
    else:
        text = render(sessions, args.format, width=width)
    text = text.rstrip("\n")+"\n"
    if args.output:
        with args.output.open("x",encoding="utf-8",newline="") as stream:
            stream.write(text)
        print(f"Saved {args.output}", file=sys.stderr)
    else:
        return text
