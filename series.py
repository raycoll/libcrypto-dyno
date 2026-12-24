"""Render paired measurements without pooling the repeated reference timings."""
from textwrap import wrap

from curves import curve_of
from hostinfo import display
from measurement import change_percent, dependency
from suites import display_name
from dispatch import dispatch_rows
from timing_header import LIBRARIES, measurement_facts, operating_system


def grid(labels, pairs, width, *, settings=()):
    """Keep the union of the operations. Wrap wide series in column groups."""
    keys = dict.fromkeys(row["operation"] for rows, _ in pairs for row in rows)
    names = ["Operation", *(display_name(k) for k in keys)]
    short = {"control failure": "failed", "clock disagreement": "clocks", "smoke only": "passed"}
    notes = {}
    columns = []
    for label, (rows, decisions) in zip(labels, pairs, strict=True):
        cells = {}
        for row in rows:
            key = row["operation"]
            status = decisions[key]
            if status in ("left", "right"):
                value = change_percent(status, row["intervals"]["cross"][1])
                cells[key] = f"{value:+.1f}%"
            else:
                cells[key] = short.get(status, status)
                if status in ("control failure", "clock disagreement"):
                    notes[cells[key]] = status
        columns.append([label, *(cells.get(key, "n/a") for key in keys)])

    if settings:
        names.extend(["", *(name for name, _ in settings)])
        for i, column in enumerate(columns):
            column.extend(["", *(values[i] for _, values in settings)])
    space = max(map(len, names))
    start = 0
    while start < len(columns):
        sizes = []
        for column in columns[start:]:
            size = max(map(len, column)) + 2
            if sizes and space + sum(sizes) + size > width:
                break
            sizes.append(size)
        if start:
            yield ""
        for i, name in enumerate(names):
            if not name:
                yield ""
                continue
            values = "".join(columns[start+j][i].rjust(size) for j, size in enumerate(sizes))
            if len(name) + len(values) > width:
                yield name
                name = ""
            yield name.ljust(min(space, max(0, width - len(values)))) + values
        start += len(sizes)
    if notes:
        yield ""
        yield from wrap("    ".join(f"{tag} = {status}" for tag, status in notes.items()), width)


def describe(build, label):
    repo = LIBRARIES.get(build["repo"], build["repo"])
    ref = build.get("commit", "")[:10] or "archive " + build["archive"][:12]
    parts = [repo, ref]
    if build.get("profile") not in (None, "default", "unknown"):
        parts.append(build["profile"])
    if build.get("dispatch_request"):
        if label != build["dispatch_request"]:
            parts.append(build["dispatch_request"])
        parts.append(build["dispatch"])
    if pin := dependency(build):
        parts.append("s2n@" + pin[:10])
    if patch := build.get("input_patch_sha256"):
        parts.append("patch@" + patch[:10])
    return "  ".join(parts)


def summary(sessions, width=80):
    first = sessions[0]
    host = first["host"]
    base = first["builds"]["left"]
    candidates = [s["builds"]["right"] for s in sessions]
    labels = [b.get("dispatch_request") or LIBRARIES.get(b["repo"], b["repo"]) for b in candidates]
    if len(set(labels)) < len(labels):
        labels = [f"pair-{i:03}" for i in range(1, len(candidates)+1)]
    lines = [curve_of(first).label, "",
             f"CPU           {display(host, shared=True)} ({host['arch']})",
             f"OS            {operating_system(host)}", ""]
    facts = dict(measurement_facts(first))
    for s in sessions[1:]:
        other = dict(measurement_facts(s))
        facts = {k: v for k, v in facts.items() if other.get(k) == v}
    for label, value in facts.items():
        lines.insert(-1, f"{label:14}{value}")
    if first.get("execution"):
        lines.insert(-1, "Execution     1 operation per call, sequential")
    sources = [("Baseline", base)]
    if (all("dispatch_request" in b for b in candidates)
            and len({(b["worker_sha256"], b.get("commit"), b.get("input_patch_sha256"))
                     for b in candidates}) == 1
            and labels == [b["dispatch_request"] for b in candidates]):
        sources.append(("Candidates", {k: v for k, v in candidates[0].items() if k != "dispatch_request"}))
    else:
        sources.extend(zip(labels, candidates, strict=True))
    for label, build in sources:
        lines.extend(wrap(describe(build, label), width, initial_indent=f"{label:14}",
                          subsequent_indent=" " * 14, break_on_hyphens=False))
    if any(b.get("origin") == "supplied" for b in [base, *candidates]):
        lines.append("Archives      Source and build flags unknown")
    if first["smoke"]:
        title = "Execution checks only"
    else:
        title = "CPU time per call vs baseline (lower is faster)"
    lines += ["", title, ""]
    pairs = [(s["cpu"], s["joint"]) for s in sessions]
    lines.extend(grid(labels, pairs, width, settings=list(dispatch_rows(candidates))))
    if any(s["exclusion"] for s in sessions):
        for label, s in zip(labels, sessions, strict=True):
            if s["exclusion"]:
                lines.extend(wrap(f"{label} excluded. {s['exclusion']}", width))
    if any("n/a" in line for line in lines):
        lines.append("n/a = operation absent from that comparison")
    return "\n".join(lines)


def saved_series(root, sessions):
    """Only combine sibling captures from the same baseline and measurement setup."""
    from pathlib import Path
    from results import identity
    if len(sessions) < 2:
        return False
    first = sessions[0]
    for i, session in enumerate(sessions, 1):
        expected = root / f"pair-{i:03}" / "capture"
        if [Path(p) for p in session["paths"]] != [expected]:
            return False
        if identity(session["builds"]["left"]) != identity(first["builds"]["left"]):
            return False
        if any(session[k] != first[k] for k in ("curve", "suite", "smoke", "estimator", "host")):
            return False
    # A run using --pair stores only captures here. Reject a filtered or partial series.
    return sum(p.is_dir() for p in root.glob("pair-*")) == len(sessions)
