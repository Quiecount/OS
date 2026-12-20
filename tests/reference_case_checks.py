"""Adapter assertions only: no reference detector logic or rules are copied."""


def judge(spec, rows, target_pids, truth_valid, unsupported=False):
    targets = set(target_pids)
    scoped = [r for r in rows if r.get("event") == "diagnosis" and r.get("pid") in targets]
    matches = [r for r in scoped if r.get("type") == spec.get("expected")
               and ("syscall_id" not in spec or r.get("id") == spec["syscall_id"])]
    false = [r for r in scoped if r.get("type") in spec.get("forbidden", [])]
    if unsupported:
        status = "UNSUPPORTED"
    elif not truth_valid:
        status = "GROUND_TRUTH_FAIL"
    elif false:
        status = "FAIL"
    elif spec.get("positive") and not matches:
        status = "FAIL"
    else:
        status = "PASS"
    return {"status": status, "target_pids": sorted(targets), "matched_diagnoses": len(matches),
            "forbidden_diagnoses": len(false), "target_diagnosis_types": sorted({r["type"] for r in scoped}),
            "other_process_diagnoses": sum(r.get("event") == "diagnosis" and r.get("pid") not in targets for r in rows),
            "first_match_monotonic_ns": min((r["ts_ns"] for r in matches), default=None)}
