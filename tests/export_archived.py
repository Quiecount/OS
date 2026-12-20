"""把已核验的历史实验导出为匿名回放。标签只写入独立清单。"""
import argparse
import hashlib
import json
import sys
from pathlib import Path
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from analysis.archived import convert, validate
from analysis.sample_diagnostics import features
from audit_legacy_samples import read_member, decode

TARGETS = {"I-02": None, "I-03": "IO_JITTER", "M-01": "MEM_PRESSURE",
           "M-04": "OOM_KILL", "M-08": None}


def export(archive, audit, output):
    output.mkdir(parents=True, exist_ok=True)
    labels = {}
    with ZipFile(archive) as z:
        for case in json.loads(audit.read_text())["experiments"]:
            key = case["case"]
            if key not in TARGETS or "error" in case or not case["truth_conditions_valid"]:
                continue
            raw, ref = read_member(z, case["source_ref"]["member"])
            digest = hashlib.sha256(raw).hexdigest()
            if ref["sha256"] != digest or digest != case["source_ref"]["sha256"]:
                raise ValueError("原始数据哈希与审核记录不符")
            data = features([decode(line) for line in raw.splitlines() if line.strip()])
            rows = list(convert(data, digest))
            if not rows or len({validate(row) for row in rows}) != 1:
                raise ValueError("历史实验内容缺失或场景冲突")
            name = digest[:16]+".jsonl"
            if name in labels:
                raise ValueError("重复样本，不能作为独立实验")
            (output/name).write_text("".join(json.dumps(r)+"\n" for r in rows))
            labels[name] = dict(case=key, expected=TARGETS[key], sha256=digest, group=case["group"],
                                split=case["split"], records=case["raw_records"])
    (output/"labels.json").write_text(json.dumps(labels, indent=2)+"\n")
    return len(labels)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    for arg in ("archive", "audit", "output"):
        ap.add_argument(arg, type=Path)
    print(export(**vars(ap.parse_args())))
