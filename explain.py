"""Describe timing boundaries and show the evidence for a selected public API."""
import json

from curves import CURVES, check_selection
from report import combined, report_header, timing_change
from suites import FASTP, has_fastp, timing_boundary, matches, display_order, in_suite, catalog, registry_digest, public_name, display_name


def explain(args):
    selected = {key for curve in CURVES.values() for fastp in (False, True) for key in catalog(curve, fastp)
                if matches(key, args.api, curve)}
    folder = args.folder
    if folder and not (folder/"registration.json").exists() and (folder/"capture").is_dir():
        folder = folder/"capture"
    evidence = combined(folder, operations=selected) if folder else None
    reg = evidence["cpu"]["registration"] if evidence else None
    requested = getattr(args, "bench", None)
    curve = check_selection(requested, reg) if reg else CURVES[requested or "p384"]
    fastp = has_fastp(reg["builds"]) if reg else bool(selected and selected <= FASTP.keys())
    operations = catalog(curve, fastp)
    query = args.api
    suite = args.suite
    if requested and not (reg or query or suite):
        suite = "libcrypto"
    result = dict(curve=curve.name, registry_sha256=registry_digest(curve, fastp), workloads=[])
    if reg:
        result.update(estimator=evidence["cpu"]["estimator"], registration=reg, raw_sha256=evidence["cpu"]["manifest"]["sha256"]["raw.csv"],
                      exclusion=evidence["exclusion"], peak_load=evidence["peak_load"])
        samples = {clock: {r["operation"]: r for r in evidence[clock]["results"]}
                   for clock in ("cpu", "wall")}
    for key in display_order(operations, suite or (reg and reg.get("suite"))):
        spec = operations[key]
        if not in_suite(spec, suite):
            continue
        api = public_name(key)
        if not matches(key, query, curve):
            continue
        row = {k: spec[k] for k in ("id", "calls", "tier", "scope", "fixtures")}
        row["boundary"] = timing_boundary(key, curve)
        row["api"] = api
        if reg:
            if key not in reg["cycles"]:
                if not query and not args.suite:
                    continue
                row["status"] = "absent from capture"
                row["probes"] = {side: build.get("probes", {}).get(key, "unrecorded")
                                 for side, build in reg["builds"].items()}
            else:
                cycles = reg["cycles"][key]
                row.update(status=evidence["joint"][key], cycles=cycles,
                           timed_calls_per_batch=15*cycles, warmup_calls_per_batch=15*(cycles//2),
                           cpu=samples["cpu"][key], wall=samples["wall"][key])
        result["workloads"].append(row)
    if not result["workloads"]:
        raise ValueError("No matching workload. Run ./dyno explain to list IDs and API names.")
    if args.json:
        return json.dumps(result, indent=2)
    if reg:
        lines = report_header(evidence["cpu"])
        lines.append("raw.csv SHA-256 " + result["raw_sha256"])
        if not reg["smoke"] and any("cpu" in row for row in result["workloads"]):
            lines.append(f"{reg['rounds']} rounds | {reg.get('suite', 'core')} | paired left/right ratios")
        elif query and all("probes" in row for row in result["workloads"]):
            lines.insert(0, f"{query} was not recorded in this capture.")
        if evidence["exclusion"]:
            lines.append("EXCLUDED | " + evidence["exclusion"])
    else:
        label = "shared calls" if suite in ("libcrypto", "review") else "catalog"
        lines = [f"{curve.label} {label} | check support with ./dyno compare LEFT RIGHT --bench {curve.name} --capabilities"]
    def scope(row):
        return "shared" if row["scope"] == "both" else row["scope"]

    if not query:
        column = "Result" if reg else "Scope"
        lines += ["", f"{'Suite':12} {'ID':24} {column:20} API or workflow"]
        for row in result["workloads"]:
            lines.append(f"{row['tier']:12} {row['id']:24} {row.get('status', scope(row)):20} {display_name(row['id'])}")
        lines += ["", f"Use ./dyno explain ID --bench {curve.name} for timing details. Add --from DIR to inspect evidence."]
        return "\n".join(lines)
    for row in result["workloads"]:
        lines += ["", f"{display_name(row['id'])} | {row['id']} | {row['tier']} | {scope(row)}",
                  row["boundary"]]
        if row["calls"] != [row["api"]]:
            lines.append("Calls  " + ", ".join(row["calls"]))
        if not reg:
            continue
        if "probes" in row:
            probes = row["probes"]
            if len(result["workloads"]) > 1:
                lines.append("Absent from capture.")
            if reg.get("requested") and row["id"] not in reg["requested"]:
                lines.append("Outside the requested selection.")
            elif not in_suite(operations[row["id"]], reg.get("suite", "core")):
                lines.append("Outside the recorded suite.")
            lines.append("Probes  " + "  ".join(f"{k} {v}" for k, v in probes.items()))
            if "unrecorded" in probes.values():
                lines.append("Unrecorded support is unknown.")
            continue
        status = row["status"]
        if status in ("left", "right"):
            status = timing_change(status, row["cpu"]["intervals"]["cross"][1])
        if reg["smoke"]:
            lines.append("Execution check only | no timing")
            continue
        lines.append(f"Change  {status}")
        lines.append(f"Batch  {row['cycles']} cycles, 15 fixtures, "
                     f"{row['warmup_calls_per_batch']:,} warm-up and {row['timed_calls_per_batch']:,} timed calls")
        for clock in ("cpu", "wall"):
            estimate = row[clock]
            low, mid, high = estimate["intervals"]["cross"]
            left, right = estimate["us"]
            rates = estimate["ops_per_sec"]
            unit = "CPU" if clock == "cpu" else "elapsed"
            lines += [f"{clock.upper():4}  left {left:.3f}  right {right:.3f} us/call",
                      f"      Derived calls per {unit} second   left {rates[0]:,.0f}  right {rates[1]:,.0f}",
                      f"      Paired left/right {mid:.4f}  95% interval [{low:.4f}, {high:.4f}]"]
            for side in ("left", "right"):
                lo, _, hi = estimate["intervals"][side+"_self"]
                state = "pass" if lo >= 1/1.02 and hi <= 1.02 else "FAIL"
                lines.append(f"      {side:5} control [{lo:.5f}, {hi:.5f}]  {state}")
    if reg and not reg["smoke"] and any("cpu" in row for row in result["workloads"]):
        lines += ["", "CPU change is relative to the left build. A difference requires CPU and wall intervals "
                  "both below 1/1.05 or both above 1.05.",
                  "All four 95% control intervals must stay within 1/1.02 to 1.02."]
    return "\n".join(lines)
