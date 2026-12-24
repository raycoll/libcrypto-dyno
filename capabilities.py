"""Report the intersection of completed worker probes without starting a timer."""
from curves import curve_of
from suites import CORE, FASTP, catalog, display_name


def matrix(records):
    curve = curve_of(records[0])
    if any(curve_of(record) != curve for record in records):
        raise ValueError("All workers must use the same curve")
    inputs = [{key: record[key] for key in
               ("repo", "commit", "archive", "worker_sha256", "headers_sha256", "dispatch_request", "dispatch")
               if key in record} for record in records]
    fastp = any(record["repo"] == "fastp" for record in records)
    rows = {key: ["supported" if key in CORE or key in FASTP else record["probes"].get(key, "unprobed")
                  for record in records] for key in catalog(curve, fastp)}
    shared = [key for key, states in rows.items() if all(s == "supported" for s in states)]
    data = dict(curve=curve.name, format="p384-capabilities-v1", inputs=inputs, operations=rows, common=shared)
    if fastp:
        data["calls"] = {key: [spec[2] if item["repo"] == "fastp" else spec[1]
                                for item in inputs] for key, spec in FASTP.items()}
    return data


def render(data):
    labels = [str(i+1) for i in range(len(data["inputs"]))]
    lines = [f'{curve_of(data).label} | {len(data["common"])} common workloads | untimed checks']
    for label, item in zip(labels, data["inputs"]):
        pin = item.get("commit") or "archive " + item["archive"]
        config = f"  {item['dispatch_request']} ({item['dispatch']})" if "dispatch_request" in item else ""
        lines.append(f'{label}  {item["repo"]}  {pin}{config}')
    table = [["ID", "Operation" if "calls" in data else "API", *labels]]
    for key, states in data["operations"].items():
        cells = data["calls"][key] if "calls" in data else states
        table.append([key, display_name(key), *cells])
    widths = [max(map(len, column)) for column in zip(*table, strict=True)]
    lines.append("")
    for row in table:
        lines.append("  ".join(value.ljust(width) for value, width in zip(row, widths, strict=True)).rstrip())
    return "\n".join(lines)
