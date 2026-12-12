#!/usr/bin/env python3
"""Run reviewed external test workloads against our own unmodified probes.

Only workload sources are reused; no external analyzer/probe is built or loaded.
One pair is a compatibility experiment, not formal performance acceptance.
"""
import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import statistics
import subprocess
import time

ROOT = Path(__file__).resolve().parents[1]
HASHES = {"cpu": "e37a3abb526b7da2b3296f3813cddc59ed139a2062626f9c42a6546447a3b0d2",
          "syscall": "9b86d4b9fbdd0bdf063fd1c0061052129b52b3eebb9137052a4335f9d3323667"}
LOADERS = {"cpu": "cpu_hog", "syscall": "syscall_hotspot"}


def percentile(data):
    rank = (data["units"]*99+99)//100
    total = 0
    for bucket in sorted(data["latency_histogram"], key=lambda b: b["upper_ns"]):
        total += bucket["count"]
        if total >= rank:
            return bucket["upper_ns"]
    raise ValueError("incomplete workload histogram")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--reference-root", type=Path, required=True, help="external project directory")
    p.add_argument("--pairs", type=int, default=1, choices=range(1, 11))
    args = p.parse_args()
    if os.geteuid() != 0:
        p.error("requires sudo/root for our eBPF loaders")
    if len(os.sched_getaffinity(0)) < 4:
        p.error("reference CPU workload requires at least four allowed CPUs")
    out = ROOT/"output/reference-workloads"/dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    out.mkdir(parents=True)
    result = {"source_url": "https://gitlink.org.cn/IlAAAzZZSM/jyedxtycgcygydwgj",
              "workload_hashes": HASHES, "started_at": dt.datetime.now(dt.timezone.utc).isoformat(),
              "pairs": args.pairs, "duration_s": 30, "warmup_s": 2,
              "purpose": "workload_compatibility_and_exploratory_overhead_not_acceptance",
              "runs": [], "summaries": {},
              "loader_sha256": {k: hashlib.sha256((ROOT/"build"/v).read_bytes()).hexdigest() for k,v in LOADERS.items()}}
    def save():
        (out/"result.json").write_text(json.dumps(result, ensure_ascii=False, indent=2)+"\n")
    save()
    try:
        for scene in ("syscall", "cpu"):
            source = args.reference_root/"tests/evaluation/workloads"/(scene+"_workload.c")
            if hashlib.sha256(source.read_bytes()).hexdigest() != HASHES[scene]:
                raise ValueError("external source changed: review it before reuse")
            binary = out/(scene+"-workload")
            subprocess.run(["cc", "-O2", "-pthread", str(source), "-o", str(binary)], check=True)
            subprocess.run([str(binary), "--self-test"], check=True)
            for pair in range(args.pairs):
                for enabled in ((False, True) if pair%2 == 0 else (True, False)):
                    name = f"{scene}-{pair}-{'on' if enabled else 'off'}"
                    monitor = None
                    with (out/(name+".stderr")).open("w") as err:
                        try:
                            if enabled:
                                monitor = subprocess.Popen([str(ROOT/"build"/LOADERS[scene]), "--duration", "38",
                                    "--output", str(out/(name+".jsonl"))], stdout=subprocess.DEVNULL, stderr=err)
                                # Do not begin the workload until loader confirms attachment.
                                deadline = time.monotonic()+10
                                while True:
                                    if monitor.poll() is not None:
                                        raise RuntimeError("our loader exited before attachment")
                                    if "已启动" in (out/(name+".stderr")).read_text(encoding="utf8"):
                                        break
                                    if time.monotonic() >= deadline:
                                        raise RuntimeError("our loader readiness timed out")
                                    time.sleep(.05)
                            raw = subprocess.check_output([str(binary), "30", "2"], text=True, timeout=45)
                            (out/(name+"-truth.json")).write_text(raw)
                            truth = json.loads(raw)
                            record = {"scene": scene, "pair": pair, "enabled": enabled,
                                      "throughput": truth["units"]/30,
                                      "mean_ns": truth["latency_sum_ns"]/truth["units"],
                                      "p99_upper_ns": percentile(truth)}
                            result["runs"].append(record)
                        finally:
                            if monitor and monitor.poll() is None:
                                monitor.send_signal(2)
                                try:
                                    monitor.wait(timeout=10)
                                except subprocess.TimeoutExpired:
                                    monitor.kill(); monitor.wait()
                            if monitor and monitor.returncode != 0:
                                raise RuntimeError("our loader failed during workload")
                    save()
            records = [r for r in result["runs"] if r["scene"] == scene]
            off, on = ([r["throughput"] for r in records if r["enabled"] == e] for e in (False, True))
            cv = statistics.stdev(off)/statistics.mean(off) if len(off)>1 else None
            result["summaries"][scene] = {"off_median": statistics.median(off), "on_median": statistics.median(on),
                "throughput_loss_percent": 100*(1-statistics.median(on)/statistics.median(off)),
                "baseline_cv": cv, "formal_target_met": None,
                "note": "外部项目 AUTO 与本工具全量统计功能不等价，不作跨项目优劣排名"}
            save()
        result["execution"] = "completed"
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        result["execution"] = "failed"
        result["error"] = str(exc)
    result["finished_at"] = dt.datetime.now(dt.timezone.utc).isoformat()
    save()
    print("REFERENCE_WORKLOAD_REPORT="+str(out/"result.json"), flush=True)
    return int(result["execution"] != "completed")


if __name__ == "__main__":
    raise SystemExit(main())
