"""Display v2 paired captures. Retain the original reader entry points."""
from evidence import load
from curves import curve_of
from hostinfo import display
from local_io import FIXTURE
from measurement import CONTROL, ESTIMATOR, LEGACY, change_percent, dependency, interval, joint_verdict, outcome
from suites import display_name


def replay(folder, timer="cpu", *, operations=None, estimator=ESTIMATOR):
    return load(folder, FIXTURE).clock(timer, operations, estimator)


def combined(folder, *, operations=None, estimator=ESTIMATOR):
    return load(folder, FIXTURE).both(operations, estimator)


def warn_single(report):
    """Leave the historical machine document unchanged."""
    import sys
    if not report["registration"]["smoke"]:
        print("Single-clock diagnostics only. Exclusion and joint decisions are absent. "
              "Use replay --timer both --json before drawing conclusions.", file=sys.stderr)


def identify(side):
    if side.get("origin") == "supplied":
        return (f"{side['repo']} (headers) supplied archive@{side['archive'][:10]} "
                f"worker@{side['worker_sha256'][:10]}")
    label = side["repo"] + "@" + side["commit"][:10]
    pin = dependency(side)
    if pin:
        label += " s2n@" + pin[:10]
    if side.get("input_patch_sha256"):
        label += " patch@" + side["input_patch_sha256"][:10]
    return label + " worker@" + side["worker_sha256"][:10]


def report_header(report):
    reg = report["registration"]
    host = reg["host"]
    lines = [curve_of(reg).label + " | " + reg["registered"], " | ".join([
        display(host), host["arch"],
        host["os"],host["kernel"],host["placement"]])]
    if not reg["smoke"]:
        lines.append("Estimator " + report.get("estimator", LEGACY))
    if "thread_clock_ns" in host:
        lines.append(f"Memory {host.get('hw.memsize','unknown')} bytes | SMT set {host['smt_siblings']} | "
                     f"governor {host['governor']} | thread clock resolution {host['thread_clock_ns']} ns")
    for side,build in reg["builds"].items():
        lines.append(f"{side:5}  {identify(build)}")
        if build.get("origin") == "supplied":
            lines.extend(["       Source and flags unknown", "       archive SHA-256 " + build["archive"],
                          "       headers SHA-256 " + build["headers_sha256"]])
        else:
            lines.append(f"       {build['repo']} commit {build['commit']}")
    return lines


def ascii_report(report):
    lines = report_header(report)
    reg = report["registration"]
    if reg["smoke"]:
        return "\n".join(lines + ["Execution check only | no timing verdict"] +
                         [display_name(row["operation"]) for row in report["results"]])
    lines.insert(0, "Single-clock diagnostics only. Use --timer both to check exclusions and controls.")
    lines.append(f"{report['timer']} us/call | paired left / right [95%] | one session")
    controls=[]
    for row in report["results"]:
        name=display_name(row["operation"])
        l,r=row["us"]
        ci=row["intervals"]
        lo,mid,hi=ci["cross"]
        lines.append(f"{name} | {report['timer'].upper()} only | {diagnostic(row['verdict'])}")
        lines.append(f"  left {l:.2f}  right {r:.2f} us/call  left/right {mid:.3f} [{lo:.3f},{hi:.3f}]")
        controls.append(f"{name:35} "+"  ".join(f"[{ci[k][0]:.4f},{ci[k][2]:.4f}]" for k in ("left_self","right_self")))
    return "\n".join(lines+["","Same-build checks (95%)             Left control     Right control"]+controls)


def timing_summary(decisions):
    from collections import Counter
    counts = Counter(decisions)
    total = sum(counts.values())
    differences = counts.pop("left", 0) + counts.pop("right", 0)
    parts = [f"{total} workload" + ("s" if total != 1 else "")]
    if differences:
        noun = "difference" if differences == 1 else "differences"
        parts.append(f"{differences} {noun} beyond 5%")
    for status, n in sorted(counts.items(), key=lambda item: item[0] != "within 5%"):
        if n > 1 and status in ("control failure", "clock disagreement"):
            status += "s"
        parts.append(f"{n} {status}")
    return " | ".join(parts)


def timing_change(status, ratio):
    change = change_percent(status, ratio)
    return status if change is None else f"right {change:+.1f}% CPU time"


def diagnostic(status):
    # Keep the historical v2 machine vocabulary at the serialization boundary.
    return {"Left lead":"lower time on left", "Right lead":"lower time on right"}.get(status, status)


def decision_line(row, status):
    label = timing_change(status, row["intervals"]["cross"][1])
    if status in ("control failure", "excluded", "clock disagreement", "uncertain"):
        label += " | diagnostics only"
    return f"{display_name(row['operation'])}   {label}"


def combined_text(data):
    cpu = data["cpu"]
    reg = cpu["registration"]
    if reg["smoke"]:
        return ascii_report(cpu)
    rows = cpu["results"]
    single = len(rows) == 1 and not data["exclusion"]
    if data["exclusion"]:
        heading = f"EXCLUDED | {data['exclusion']} | do not cite these timings"
    elif single:
        heading = decision_line(rows[0], data["joint"][rows[0]["operation"]])
    else:
        heading = timing_summary(data["joint"].values())
    lines = [heading, *report_header(cpu),
             "raw.csv SHA-256 " + cpu["manifest"]["sha256"]["raw.csv"]]
    if "rounds" in reg:
        lines.append(f"{reg['rounds']} rounds in one session")
    if any(status in ("left", "right") for status in data["joint"].values()):
        lines.append("CPU change is relative to the left build. Both clocks must agree.")

    for a, b in zip(rows, data["wall"]["results"], strict=True):
        status = data["joint"][a["operation"]]
        lines.append("")
        if not single:
            lines.append(decision_line(a, status))
        if status == "clock disagreement":
            lines.append(f"CPU {diagnostic(a['verdict'])} | Wall {diagnostic(b['verdict'])}")
        lines.append("us/call       left      right    paired left/right (95% interval)")
        for clock, row in (("CPU", a), ("Wall", b)):
            left, right = row["us"]
            lo, mid, hi = row["intervals"]["cross"]
            lines.append(f"{clock:4} {left:13.3f} {right:10.3f}    {mid:.3f} [{lo:.3f}, {hi:.3f}]")
        passed = all(1 / CONTROL <= row["intervals"][key][0] and row["intervals"][key][2] <= CONTROL
                     for row in (a, b) for key in ("left_self", "right_self"))
        check = "pass" if passed else "FAIL"
        lines.append(f"Same-build (95%) {check}       left                right")
        for clock, row in (("CPU", a), ("Wall", b)):
            checks = []
            for key in ("left_self", "right_self"):
                lo, _, hi = row["intervals"][key]
                checks.append(f"[{lo:.4f}, {hi:.4f}]")
            lines.append(f"{clock:4}                 " + "    ".join(checks))
    return "\n".join(lines)
