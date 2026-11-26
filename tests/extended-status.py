#!/usr/bin/env python3
"""Read-only compact progress for the extended-case verification batch."""
import json
from pathlib import Path

root = Path(__file__).resolve().parents[1]
result = {}
for label, directory in (("reference", "reference-cases"), ("quality", "quality")):
    pointer = root/"output"/directory/"latest.txt"
    if pointer.exists():
        folder = Path(pointer.read_text().strip())
        report = json.loads((folder/"report.json").read_text())
        result[label] = {"folder": str(folder), "active": report.get("active_case", report.get("active_phase")),
                         "finished_at": report.get("finished_at"), "cases": len(report.get("cases", [])),
                         "counts": report.get("counts")}
paths = sorted((root/"output/reference-workloads").glob("*/result.json"))
if paths:
    report = json.loads(paths[-1].read_text())
    result["performance"] = {"file": str(paths[-1]), "runs": len(report["runs"]),
                             "execution": report.get("execution", "running"),
                             "summaries": report["summaries"]}
marker = root/"output/extended-scenarios.exit"
if marker.exists():
    result["exit_marker"] = marker.read_text().strip()
print(json.dumps(result, ensure_ascii=False))
