"""An offline two-clock view of verified public API sessions."""
from collections import defaultdict
from math import ceil, log2

from hostinfo import display
from paper import STYLE, esc, plot
from results import QueryError
from report import dependency, identify, timing_change
from curves import curve_of, curve_title, CURVES
from suites import timing_boundary, display_order, OPERATIONS, FASTP, display_name


def comparison(label, pair, cpu, wall, status, extent):
    muted = status in ("control failure", "excluded", "clock disagreement", "uncertain")
    low, point, high = cpu["intervals"]["cross"]
    image = plot(dict(low=low, paired_ratio=point, high=high), extent, muted)
    decision = timing_change(status, point)
    controls = []
    times = []
    ratios = []
    for clock, row in (("CPU", cpu), ("Wall", wall)):
        lo, mid, hi = row["intervals"]["cross"]
        ratios.append(f"{mid:.3f} [{lo:.3f}, {hi:.3f}]")
        times.append(" / ".join(f"{v:.3f}" for v in row["us"]))
        rates = " / ".join(f"{v:,.0f}" for v in row["ops_per_sec"])
        unit = "CPU" if clock == "CPU" else "elapsed"
        controls.append(f"<b>{clock}</b> · {rates} calls per {unit} second")
        for key in ("left", "right"):
            lo, _, hi = row["intervals"][key+"_self"]
            flag = "FAIL" if lo < 1/1.02 or hi > 1.02 else "pass"
            controls.append(f"{key} [{lo:.5f}, {hi:.5f}] {flag}")
    return (f'<tr class="{"muted" if muted else "valid"}"><td><a href="#{label}">{label}</a> · {pair}</td>'
            f'<td>{times[0]}<small>{times[1]}</small></td><td>{image}</td>'
            f'<td>{ratios[0]}<small>{ratios[1]}</small></td>'
            f'<td><details><summary>{esc(decision)}</summary>{"<br>".join(controls)}</details></td></tr>')


def render_paper(sessions):
    from reporting import summary, report_estimator
    builds, groups, receipts = {}, defaultdict(list), []
    for i, session in enumerate(sessions, 1):
        label = f"S{i}"
        host = session["host"]
        curve = curve_of(session)
        machine = f"{curve.label} · {display(host)} · {host['arch']} · {host['os']} {host.get('kernel','')}"
        names = []
        for side in ("left","right"):
            b = session["builds"][side]
            key = (b["worker_sha256"], b["archive"], b.get("commit"), b.get("profile"), b.get("origin"),
                   b.get("dispatch_request"), b.get("dispatch"))
            if key not in builds:
                builds[key] = (f"B{len(builds)+1}", b)
            names.append(builds[key][0])
        pair = " / ".join(names)
        state = "execution check only" if session["smoke"] else session["exclusion"] or "measured"
        receipts.append(f'<p id="{label}"><b>{label} · {pair}</b> · {esc(machine)} · {esc(session["suite"])} · '
                        f'{esc(session["registered"])} · {esc(state)}<br>raw.csv SHA-256 <code>{esc(session["raw_sha256"])}</code></p>')
        if session["smoke"]:
            continue
        for a,b in zip(session["cpu"],session["wall"],strict=True):
            op = a["operation"]
            groups[op,machine,curve.name].append((label,pair,a,b,session["joint"][op]))
    if not groups:
        raise QueryError("HTML requires timings. Use an ASCII report for execution checks.")
    title = curve_title(sessions) + " operation timings"
    lines = ['<!doctype html><html lang="en"><head><meta charset="utf-8">',
             '<meta name="viewport" content="width=device-width,initial-scale=1">',
             """<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">""",
             f'<title>{title}</title><style>{STYLE}',
             """body{max-width:1160px}header{text-align:center;border-block:2px solid;padding:1.4em 0}
header p{margin:auto}h1{font-size:clamp(1.65em,4vw,2.35em);font-weight:500}
a{color:#00595b}body{overflow-wrap:anywhere}summary{overflow-wrap:anywhere;cursor:pointer;font-weight:bold;text-decoration:underline;text-underline-offset:3px}
small{display:block;color:#4a6171;font:12px/1.5 ui-monospace,monospace}
details{font-size:12px;line-height:1.7}td{vertical-align:top}
td:first-child{position:sticky;left:0;background:white}td:nth-child(3){width:20%}
.muted td{color:#57616d;background:#f2f3f3}article{scroll-margin-top:1em}
nav{margin:1.4em 0}nav a{overflow-wrap:anywhere}h3{margin-top:1.5em}
@media(max-width:600px){body{padding:12px}h2{font-size:1.3em}td:first-child{font-size:11px}table{font-size:12px}}
@media print{td,th{white-space:normal;font-size:9pt}td:first-child{position:static}svg{min-width:100px}}
</style></head><body>""",
             f'<header id="top"><div class="tag">Libcrypto · {esc(report_estimator(sessions))}</div><h1>{title}</h1>',
             '</header>',
             '<p>'
             'Select a result to see same-build checks and rates. Session links show the raw sample digest.</p>',
             '<details><summary>How to read the intervals</summary>'
             '<p>Ratios below one mean less time on the left. CPU changes use the left build as the reference. '
             'The plot shows the paired CPU ratio and 95% interval on a log scale.</p>'
             '<p>To report a difference, CPU and wall intervals must both fall below 1/1.05 or both exceed 1.05. '
             'All four same-build intervals must stay within 1/1.02 to 1.02. Skip excluded sessions. Compare matching build profiles.</p>'
             '<p>Intervals use 10,000 two-round block resamples over 24 rounds. '
             'Each comparison stands alone, without a multiple-testing correction.</p></details>',
             '<h2>Results</h2>',
             *(f'<p><a href="#S{i}">S{i}</a> · {esc(summary(s))}</p>' for i,s in enumerate(sessions,1)),
             '<h2>Builds</h2>']
    for label, b in builds.values():
        profile = b.get("profile","unknown")
        size = f"{b['object_size']:,} worker bytes" if "object_size" in b else "size unrecorded"
        fields = [("Source", b.get("commit")),("Effective tree", b.get("effective_tree")),
                  ("Patch", b.get("input_patch_sha256")),("s2n-bignum",dependency(b)),
                  ("Headers", b.get("headers_sha256")),("Archive", b["archive"]),("Worker", b["worker_sha256"])]
        lines.append(f'<details><summary>{label} · {esc(identify(b))} · {esc(profile)} · {size}</summary>')
        if b.get("origin") == "supplied":
            lines.append("<p>Provider inferred from headers. Source and compiler flags unknown.</p>")
        for field,value in fields:
            if value:
                lines.append(f'{field} <code>{esc(value)}</code><br>')
        lines.append("</details>")
    suite = "libcrypto" if all(s["suite"] == "libcrypto" for s in sessions) else None
    order = display_order([*OPERATIONS, *FASTP], suite)
    ordered = sorted(groups, key=lambda key: (order.index(key[0]), key[1]))
    if len(ordered) > 1:
        lines.append('<nav aria-label="Operations">'+"".join(
            f'<a href="#op{i}">{CURVES[name].label} {esc(display_name(op))}</a>' for i,(op,_,name) in enumerate(ordered))+"</nav>")
    for i, (op,machine,name) in enumerate(ordered):
        group = groups[op,machine,name]
        extent = max(1,ceil(max(abs(log2(v)) for _,_,a,_,_ in group for v in a["intervals"]["cross"])))
        scale = 2**extent
        lines += [f'<article id="op{i}"><div class="tag">{esc(machine)}</div><h2>{esc(display_name(op))}</h2>',
                  f'<p>{esc(timing_boundary(op, CURVES[name]))}</p>',
                  '<p class="scroll-hint">Scroll right for intervals and same-build checks.</p>',
                  f'<div class="scroll" tabindex="0" role="region" aria-label="Timing and checks"><table><thead><tr><th>Session · left / right</th><th>µs/call · left/right<small>CPU then wall</small></th>'
                  f'<th>1/{scale} · 1 · {scale}</th><th>Paired left/right (95%)<small>CPU then wall</small></th><th>Change &amp; checks</th></tr></thead><tbody>']
        lines.extend(comparison(*row,extent) for row in group)
        lines.append('</tbody></table></div><a class="back" href="#top">Back to top</a></article>')
    lines += ['<section><h2>Recorded sessions</h2>',*receipts,'</section></body></html>']
    return "\n".join(lines)
