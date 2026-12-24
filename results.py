"""Browse local capture folders without treating an export as another trial."""
import json
import os
from pathlib import Path
import shlex

from suites import matches, display_name
from hostinfo import display
from report import combined, dependency, identify, timing_change
from suites import in_suite, catalog
from curves import CURVES, curve_of, curve_title


class QueryError(ValueError):
    """The requested filters or report options cannot select a result."""


def replay_folder(root):
    """Accept the output of one compare without searching for a replacement capture."""
    evidence = ("manifest.json", "registration.json", "raw.csv", "host.jsonl")
    if not root.is_dir() or any((root / name).exists() for name in evidence):
        return root
    pairs = sorted(p for p in root.glob("pair-[0-9]*") if p.is_dir())
    if pairs:
        pair = next((p for p in pairs if (p / "capture/manifest.json").is_file()), None)
        if pair is None:
            raise FileNotFoundError(f"No completed pair captures in {root}.")
        table = shlex.join(["./dyno", "report", "--from", str(root), "--format", "ascii"])
        example = shlex.join(["./dyno", "replay", "--from", str(pair / "capture")])
        raise FileNotFoundError(f"Choose one pair in {root}. For the table, run {table}. "
                                f"To replay {pair.name}, run {example}.")
    if (root / "lock.json").is_file():
        capture = root / "capture"
        if (capture / "manifest.json").is_file():
            return capture
        message = f"No completed capture in {root}."
        if (root / "build/build.json").is_file():
            message += f" Saved build: {root / 'build'}."
        raise FileNotFoundError(message)
    return root


def folders(root):
    if not root.is_dir():
        raise FileNotFoundError(f"No directory {root}. Use --from DIR or run compare first.")
    for folder, dirs, names in os.walk(root):
        dirs[:] = sorted(d for d in dirs if not d.startswith("."))
        if "registration.json" in names:
            if "manifest.json" not in names:
                raise ValueError(f"Incomplete capture in {folder}. Choose a finished directory with --from.")
            yield Path(folder)
        elif "build.json" in names and "left-worker" in names:
            dirs[:] = []


def identity(build):
    fields = ("repo", "origin", "commit", "effective_tree", "input_patch_sha256", "profile",
              "worker_sha256", "archive", "headers_sha256", "dispatch_request", "dispatch")
    return tuple(build.get(k) for k in fields) + (dependency(build),)


def discover(root, api, suite, *, estimates=False, allow_empty=False, curve_filter=None, include_schedule=False):
    selected = {k for curve in CURVES.values() for fastp in (False, True) for k,v in catalog(curve, fastp).items()
                if in_suite(v, suite) and matches(k, api, curve)}
    if not selected:
        scope = f" in suite {suite}" if suite else ""
        raise QueryError(f"Unknown workload {api!r}{scope}. Run ./dyno explain to list names.")
    sessions = {}
    verified = False
    for folder in folders(root):
        try:
            # Validate the complete schedule even when skipping unrelated estimates.
            data = combined(folder, operations=selected if api or estimates else set())
        except (ValueError, KeyError, TypeError, OSError) as exc:
            raise ValueError(f"Cannot verify {folder}: {exc}") from exc
        cpu = data["cpu"]
        reg = cpu["registration"]
        curve = curve_of(reg)
        verified = True
        if curve_filter and curve.name != curve_filter:
            continue
        keys = sorted(k for k in selected.intersection(reg["cycles"]) if matches(k, api, curve))
        if not keys:
            continue
        raw = cpu["manifest"]["sha256"]["raw.csv"]
        record = dict(curve=curve.name, estimator=cpu["estimator"], paths=[str(folder)], raw_sha256=raw, registered=reg["registered"],
                      host=reg["host"], suite=reg.get("suite","core"), smoke=reg["smoke"],
                      builds=reg["builds"], operations=keys, exclusion=data["exclusion"],
                      peak_load=data["peak_load"], joint=data["joint"], cpu=cpu["results"], wall=data["wall"]["results"])
        if include_schedule:
            record.update(rounds=reg["rounds"], cycles={k: reg["cycles"][k] for k in keys})
        if "execution" in reg:
            record["execution"] = reg["execution"]
        previous = sessions.get(raw)
        if previous is None:
            sessions[raw] = record
            continue
        fields = ("curve", "registered", "suite", "smoke", "operations", "exclusion", "joint")
        if (any(previous[k] != record[k] for k in fields) or
                any(identity(previous["builds"][k]) != identity(reg["builds"][k])
                    for k in ("left","right"))):
            raise ValueError(f"Conflicting copies of {raw}. Inspect {folder} separately.")
        previous["paths"].append(str(folder))
    if not sessions and not (allow_empty and verified):
        raise QueryError(f"No matching captures in {root}. Check the filters or choose another --from DIR.")
    return sorted(sessions.values(), key=lambda s: (s["registered"], s["raw_sha256"]))


def render(args):
    root = args.folder or Path("runs")
    if args.allow_empty and not args.json:
        raise ValueError("--allow-empty requires --json")
    sessions = discover(root, args.api, args.suite, estimates=bool(args.html),
                        allow_empty=args.allow_empty, curve_filter=args.bench)
    if args.html:
        from result_paper import render_paper
        paper = render_paper(sessions)
        with args.html.open("x", encoding="utf-8") as f:
            f.write(paper)
        return f"Saved {args.html}"
    if args.json:
        return json.dumps({"sessions":sessions}, indent=2)
    lines = [] if len(sessions) == 1 else [f"{curve_title(sessions)} | {len(sessions)} distinct captures in {root} | read each separately"]
    if args.api and any(not s["smoke"] for s in sessions):
        lines.append("CPU and wall time must agree on the change.")
    for session in sessions:
        host = session["host"]
        path = session["paths"][0]
        title = "execution check only" if session["smoke"] else "measured"
        if session["exclusion"]:
            title = "EXCLUDED | " + session["exclusion"]
        if lines:
            lines.append("")
        lines += [f"{path} | {curve_of(session).label} | {session['suite']} | {title} | {session['registered']}",
                  f"  {display(host)} | {host['arch']} | {host['os']} | raw.csv SHA-256 prefix {session['raw_sha256'][:12]}"]
        for side in ("left", "right"):
            build = session["builds"][side]
            lines.append(f"  {side:5}  {identify(build)} | {build.get('profile','unknown')}")
        for a,b in zip(session["cpu"],session["wall"],strict=True):
            name = display_name(a["operation"])
            status = session["joint"][a["operation"]]
            if session["smoke"]:
                lines.append(f"  {name}")
                continue
            def ci(row):
                lo,mid,hi = row["intervals"]["cross"]
                return f"{mid:.3f} [{lo:.3f},{hi:.3f}]"
            decision = timing_change(status, a["intervals"]["cross"][1])
            lines.extend([f"  {name}   {decision}",
                          f"    CPU left {a['us'][0]:.3f}  right {a['us'][1]:.3f} us/call",
                          f"    CPU paired left/right (95%)   {ci(a)}",
                          f"    Wall left {b['us'][0]:.3f}  right {b['us'][1]:.3f} us/call",
                          f"    Wall paired left/right (95%)  {ci(b)}"])
        if len(session["paths"]) > 1:
            lines.append("  Also saved in " + ", ".join(session["paths"][1:]))
        command = ["explain",args.api] if args.api else ["replay","--timer","both"]
        lines.append("  " + shlex.join(["./dyno",*command,"--from",path]))
    return "\n".join(lines)
