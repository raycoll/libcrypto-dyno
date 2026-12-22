"""Render one set of joint decisions for people and automated callers."""
from curves import curve_of, bench_option, curve_title
from report import decision_line, timing_summary, timing_change, timing_table
from measurement import change_percent, saving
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
from results import QueryError, discover
from suites import timing_boundary, display_name


def arguments(sub):
    p = sub.add_parser("report", help="format completed local captures",
        description="Print an ASCII report by default. Bundles include every workload in each session. "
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
    for side in ("left","right"):
        b = session["builds"][side]
        for key in ("repo","origin","commit","input_patch_sha256","effective_tree","profile",
                    "headers_sha256","worker_sha256","archive","object_size"):
            info[f"{side}_{key}"] = b.get(key)
        info[side+"_s2n"] = dependency(b) or None
        tools = b.get("toolchain", [])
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


def text_report(sessions, reports, fmt):
    markdown = fmt in ("markdown", "github")
    slack = fmt == "slack"
    timed = any(not session["smoke"] for session in sessions)
    title = curve_title(sessions) + (" operation timings" if timed else " execution checks (no timing)")
    lines = [("## "+title if markdown else "*"+title+"*" if slack else title)]
    if timed and fmt != "ascii":
        lines.append(f"Median thread CPU time | {report_estimator(sessions)} | CPU and wall time must agree on the change")
        if any(status in ("left", "right") for s in sessions for status in s["joint"].values()):
            lines.append("Percentages show the change in right CPU time relative to left.")
    for session, info in zip(sessions, reports, strict=True):
        rows = info["observations"]
        # Keep a standalone decision inside a copied table or chat block.
        if info["smoke"]:
            show_heading = len(sessions) > 1
        else:
            show_heading = len(rows) != 1 or fmt == "ascii"
        if show_heading or session["exclusion"]:
            heading = summary(session)
            lines.extend(["", "### "+heading if markdown else "*"+heading+"*" if slack else heading])
        else:
            lines.append("")
        host = f"{info['cpu']} | {info['arch']} | {info['os']} {info['kernel'] or ''}"
        if info["logical"]:
            host += f" | {info['logical']} logical CPUs"
        if fmt == "ascii":
            details = [f"{info['suite']} | raw.csv SHA-256 prefix {info['raw_sha256'][:12]}", info["registered"], host]
            if not info["smoke"]:
                details += [f"Median thread CPU time | {info['estimator']}",
                            "CPU and wall time must agree on the change."]
        else:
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
        lines.extend(("- " if markdown else "")+line for line in details)
        if fmt == "ascii" and len(rows) > 1 and not info["smoke"]:
            lines.append("")
            lines.extend(timing_table(session["cpu"], session["wall"], session["joint"]))
            continue
        if markdown and info["smoke"]:
            lines.append("")
        if markdown and not info["smoke"]:
            lines.extend(["", "| Operation | Left CPU us/call | Right CPU us/call | Paired left/right (95%) | Change |",
                          "|---|---:|---:|---:|---|"])
        if slack:
            if len(rows) > 4:
                lines.append(f"First 4 of {len(rows)} in fixed API order. Use --format ascii for all rows.")
            lines.append("```")
        for row in rows[:4] if slack else rows:
            api = display_name(row["operation"])
            if info["smoke"]:
                lines.append(f"- `{api}`" if markdown else api)
                continue
            a, b = f"{row['cpu_left_us']:.3f}", f"{row['cpu_right_us']:.3f}"
            interval = (f"{row['cpu_cross_ratio']:.3f} [{row['cpu_cross_low']:.3f}, "
                        f"{row['cpu_cross_high']:.3f}]")
            label = timing_change(row["decision"], row["cpu_cross_ratio"])
            if markdown:
                lines.append(f"| `{api}` | {a} | {b} | {interval} | {label} |")
            else:
                if slack or len(rows) > 1 or session["exclusion"]:
                    lines.append(f"{api}   {label}")
                lines.append(f"  {row['operation']} | CPU us/call   left {a}   right {b}")
                lines.append(f"  paired left/right (95% interval)   {interval}")
        if slack:
            lines.append("```")
    lines.extend(["","Build IDs do not establish runtime dispatch or proof coverage."])
    lines.extend(["", "Inspect one operation with ./dyno explain ID --from CAPTURE"])
    if timed:
        lines.append("Wall times and controls are in ./dyno report --from CAPTURE --format csv"
                     if fmt == "ascii" else
                     "For wall times and same-build checks, run ./dyno report --from CAPTURE --format csv")
    text = "\n".join(lines)
    return text.encode("ascii","backslashreplace").decode() if fmt == "ascii" else text


def render(sessions, fmt):
    if fmt == "html":
        from result_paper import render_paper
        return render_paper(sessions)
    reports = [describe(s) for s in sessions]
    if fmt == "json":
        return json.dumps(dict(schema_version=1, sessions=reports), indent=2, allow_nan=False)
    if fmt == "csv":
        return table(reports)
    return text_report(sessions, reports, fmt)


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
            f"{curve_title(sessions)} evidence | reader {version} | local review only\n"
            "Inspect host fields, commit visibility and distribution rights before sharing.\n"
            "Verify the ZIP digest independently. After extracting, check SHA256SUMS.\n"
            "Use the listed reader version with paired-v3. From its root run\n"
            "./dyno report --from ../evidence/sessions --format ascii\n"
            "./dyno replay --from ../evidence/sessions/session-0001 --timer both --estimator paired-v3 --json\n"
            "Adjust the relative path to your extraction. Each session stands alone.\n"
            "Replaying captured samples does not require participant repositories.\n")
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
    print(f"Saved {output} | review before sharing", file=sys.stderr)


def run(args):
    if args.output and args.output.exists():
        raise FileExistsError(args.output)
    if args.format == "bundle":
        if not args.public or not args.output or args.api is not None:
            raise QueryError("Use --format bundle --public --output FILE with complete sessions. Every workload in each selected session is included. Narrow --from instead of --api.")
        return bundle(args.folder, args.output, args.bench)
    if args.public:
        raise QueryError("Remove --public for a report, or use --format bundle --public --output FILE for a local ZIP.")
    sessions = discover(args.folder, args.api, None, estimates=True, curve_filter=args.bench)
    text = render(sessions, args.format).rstrip("\n")+"\n"
    if args.output:
        with args.output.open("x",encoding="utf-8",newline="") as stream:
            stream.write(text)
        print(f"Saved {args.output}", file=sys.stderr)
    else:
        return text
