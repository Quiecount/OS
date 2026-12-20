#!/usr/bin/env python3
"""Compact read-only status for the functional reference-case adapter."""
import json
from pathlib import Path

root = Path(__file__).resolve().parents[1]
folder = Path((root/"output/reference-cases/latest.txt").read_text().strip())
report = json.loads((folder/"report.json").read_text())
print(json.dumps({"folder": str(folder), "active_case": report.get("active_case"),
                  "execution": report.get("execution", "running"), "finished_at": report.get("finished_at"),
                  "counts": report.get("counts", {}),
                  "cases": [{k: c[k] for k in ("case_id", "round", "status", "truth_valid", "error",
                                              "matched_diagnoses", "forbidden_diagnoses", "schedstats_restored") if k in c}
                            for c in report["cases"]]}, ensure_ascii=False))
