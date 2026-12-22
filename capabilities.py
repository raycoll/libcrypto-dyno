"""Report the intersection of completed worker probes without starting a timer."""
from curves import curve_of
from suites import CORE, catalog, display_name


def matrix(records):
    curve = curve_of(records[0])
    if any(curve_of(record) != curve for record in records):
        raise ValueError("All workers must use the same curve")
    inputs = [{key: record[key] for key in
               ("repo", "commit", "archive", "worker_sha256", "headers_sha256")
               if key in record} for record in records]
    rows = {key: ["supported" if key in CORE else record["probes"].get(key, "unprobed")
                  for record in records] for key in catalog(curve)}
    shared = [key for key, states in rows.items() if all(s == "supported" for s in states)]
    return dict(curve=curve.name, format="p384-capabilities-v1", inputs=inputs, operations=rows, common=shared)


def render(data):
    labels = [str(i+1) for i in range(len(data["inputs"]))]
    lines = [f'{curve_of(data).label} | {len(data["common"])} common workloads | untimed checks']
    for label, item in zip(labels, data["inputs"]):
        pin = item.get("commit") or "archive " + item["archive"]
        lines.append(f'{label}  {item["repo"]}  {pin}')
    table = [["ID", "API", *labels]]
    for key, states in data["operations"].items():
        table.append([key, display_name(key), *states])
    widths = [max(map(len, column)) for column in zip(*table, strict=True)]
    lines.append("")
    for row in table:
        lines.append("  ".join(value.ljust(width) for value, width in zip(row, widths, strict=True)).rstrip())
    return "\n".join(lines)
