#!/usr/bin/env python3
"""Reference functional workloads + original truth gates against OUR loaders.

No peer backend is started. Original workload/truth source lives outside the
repository and must match reviewed hashes. Default 30s is a shortened run.
"""
import argparse
from collections import Counter
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import platform
import signal
import subprocess
import sys
import time

from reference_case_checks import judge

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT/"tests/reference-case-manifest.json"
ORDER = ("S-03", "C-05", "C05-N", "S-09", "S-02", "S-04", "S-06", "S-08", "C-01", "C-03", "C-06")


def read_json(path):
    return json.loads(path.read_text(encoding="utf8"))


def stop(process):
    if process and process.poll() is None:
        os.killpg(process.pid, signal.SIGINT)
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference-root", type=Path, required=True)
    parser.add_argument("--rounds", type=int, choices=range(1, 11), default=1)
    parser.add_argument("--duration", type=int, choices=range(30, 121), default=30)
    parser.add_argument("--cases", default=",".join(ORDER), help="comma-separated subset")
    args = parser.parse_args()
    selected = args.cases.split(",")
    if len(set(selected)) != len(selected) or any(c not in ORDER for c in selected):
        parser.error("--cases requires unique supported case IDs")
    if os.geteuid() != 0:
        parser.error("requires sudo/root to load OUR eBPF programs")
    if platform.machine() != "x86_64":
        parser.error("this frozen mapping uses x86_64 syscall IDs")
    if not {0, 1}.issubset(os.sched_getaffinity(0)):
        parser.error("reference CPU recipes require CPU 0 and 1")
    out = ROOT/"output/reference-cases"/dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    out.mkdir(parents=True)
    # Serialize this runner; never allow two batches to distort each other's truth.
    import fcntl
    lock = (ROOT/"output/reference-cases.lock").open("w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        parser.error("another reference-case batch is running")
    spec = read_json(MANIFEST)
    report = {"started_at": dt.datetime.now(dt.timezone.utc).isoformat(),
              "duration_s": args.duration, "rounds": args.rounds, "cases": [],
              "source": spec["source_url"], "source_archive_sha256": spec["source_archive_sha256"],
              "shortened_reference_protocol": args.duration != 90,
              "kernel": platform.release(), "machine": platform.machine(),
              "source_hashes": spec["hashes"], "active_case": None,
              "loader_arguments": "default thresholds; no --top or threshold override",
              "scope": "mapped diagnosis presence and workload PID; not peer Qt/CLI full-stack acceptance"}
    def save():
        temp = out/"report.tmp"
        temp.write_text(json.dumps(report, ensure_ascii=False, indent=2)+"\n", encoding="utf8")
        temp.replace(out/"report.json")
    (out.parent/"latest.txt").write_text(str(out)+"\n")
    print("REFERENCE_CASE_REPORT="+str(out/"report.json"), flush=True)
    save()
    ref = args.reference_root.resolve()
    try:
        for name, expected in spec["hashes"].items():
            if hashlib.sha256((ref/name).read_bytes()).hexdigest() != expected:
                raise ValueError("reference source changed or missing: "+name)
        for tool in ("stress-ng", "taskset", "cc"):
            subprocess.run(["which", tool], check=True, stdout=subprocess.DEVNULL)
        binary = out/"reference-syscall-workload"
        subprocess.run(["cc", "-O2", "-pthread", str(ref/"tests/workloads/syscall_workload.c"), "-o", str(binary)], check=True)
        lock_binary = out/"reference-lock-workload"
        subprocess.run(["cc", "-O2", "-pthread", str(ref/"tests/workloads/lock_workload.c"), "-o", str(lock_binary)], check=True)
        report["binary_sha256"] = {scene: hashlib.sha256((ROOT/"build"/name).read_bytes()).hexdigest()
                                    for scene, name in (("cpu", "cpu_hog"), ("syscall", "syscall_hotspot"))}
        report["own_source_sha256"] = {name: hashlib.sha256((ROOT/name).read_bytes()).hexdigest()
            for name in ("src/probes/cpu_hog.bpf.c", "src/probes/syscall_hotspot.bpf.c",
                         "src/loader/cpu_hog.c", "src/loader/syscall_hotspot.c", "tests/run-reference-cases.py",
                         "tests/reference_case_checks.py", "tests/reference-case-manifest.json")}
        for round_no in range(args.rounds):
            for case in selected:
                label = f"{case}-round-{round_no+1}"
                report["active_case"] = label
                save()
                folder = out/label
                folder.mkdir()
                record = {"case_id": case, "round": round_no+1, "spec": spec["cases"][case]}
                print("RUN "+label, flush=True)
                monitor, children, original = None, [], None
                truth = folder/"truth.json"
                validation = ref/"tests/scripts/validation"
                scene = record["spec"]["scene"]
                log_path = folder/"loader.stderr"
                try:
                    with log_path.open("w") as log, (folder/"workload.log").open("w") as workload_log:
                        loader = ROOT/"build"/("cpu_hog" if scene == "cpu" else "syscall_hotspot")
                        monitor = subprocess.Popen([str(loader), "--duration", str(args.duration+20),
                            "--output", str(folder/"metrics.jsonl")], stderr=log, stdout=subprocess.DEVNULL, start_new_session=True)
                        deadline = time.monotonic()+10
                        while "已启动" not in log_path.read_text(encoding="utf8"):
                            if monitor.poll() is not None or time.monotonic() > deadline:
                                raise RuntimeError("own loader did not attach")
                            time.sleep(.05)
                        # All children use bounded original workload recipes.
                        if case.startswith("S-"):
                            mode = {"S-02": "frequency", "S-04": "latency", "S-06": "frequency",
                                    "S-08": "frequency", "S-09": "transient-retry", "S-03": "error"}[case]
                            rate = 1000 if case == "S-08" else 2000 if case == "S-03" else 0
                            command = [str(binary), "--mode", mode, "--duration", str(args.duration),
                                       "--wait-ms", "20", "--rate", str(rate), "--truth", str(truth)]
                            if case == "S-06":
                                children.append(subprocess.Popen([str(binary), "--mode", "epoll-idle",
                                    "--wait-ms", "100", "--duration", str(args.duration), "--truth", str(folder/"epoll-truth.json")],
                                    stdout=workload_log, stderr=workload_log, start_new_session=True))
                            if case == "S-08":
                                command = [sys.executable, str(validation/"negative_reference.py"),
                                    "--output", str(folder/"negative-reference.json"), "--", *command]
                        elif case in ("C-05", "C05-N"):
                            command = [str(lock_binary), "--mode", "shared" if case == "C-05" else "sharded",
                                "--threads", "96" if case == "C-05" else "8", "--duration", str(args.duration),
                                "--hold-us", "2000" if case == "C-05" else "200", "--locks", "1" if case == "C-05" else "64",
                                "--timeout-ms", "100", "--yielders", "8" if case == "C-05" else "0",
                                "--burners", "2" if case == "C-05" else "0", "--burn-cpu", "1", "--truth", str(truth)]
                        elif case == "C-01":
                            workers = os.cpu_count()-1
                            command = [sys.executable, str(validation/"capture_cpu_truth.py"), "--truth", str(truth),
                                "--duration", str(args.duration), "--cpu-set", f"1-{workers}", "--", "bash",
                                str(ref/"tests/workloads/cpu_high_usage_workload.sh"), str(args.duration), f"1-{workers}", str(workers), "0", "60"]
                        elif case == "C-03":
                            setting = Path("/proc/sys/kernel/sched_schedstats")
                            original = setting.read_text()
                            (folder/"schedstats-before.txt").write_text(original)
                            setting.write_text("1\n")
                            command = [sys.executable, str(validation/"capture_workload_inventory.py"), "--output", str(truth),
                                "--duration", str(args.duration), "--", "taskset", "-c", "1", "stress-ng", "--cpu", "32",
                                "--cpu-method", "loop", "--timeout", str(args.duration)+"s", "--metrics-brief"]
                        else:  # C-06: original low-duty pulse + original independent negative reference.
                            command = [sys.executable, str(validation/"negative_reference.py"), "--output",
                                str(folder/"negative-reference.json"), "--", sys.executable,
                                str(ref/"tests/workloads/cpu_workload.py"), "--duration", str(args.duration),
                                "--busy-ms", "200", "--idle-ms", "2000", "--truth", str(truth)]
                        record["command"] = command
                        record["workload_start_monotonic_ns"] = time.monotonic_ns()
                        children.append(subprocess.Popen(command, stdout=workload_log, stderr=workload_log, start_new_session=True))
                        for child in children:
                            if child.wait(timeout=args.duration+30) != 0:
                                raise RuntimeError("reference workload failed; see workload.log")
                        time.sleep(2)  # drain final completed intervals before stopping loader
                        stop(monitor)
                        if monitor.returncode != 0:
                            raise RuntimeError("own loader failed")
                    t = read_json(truth)
                    record["truth"] = t
                    targets = t.get("pids", [t.get("pid")])
                    if case in ("S-02", "S-04", "S-03", "S-06"):
                        check_case = "S-02" if case == "S-06" else case
                        raw = subprocess.run([sys.executable, str(validation/"check_syscall_truth.py"), "--case-id", check_case,
                                              "--truth", str(truth)], capture_output=True, text=True)
                        gate = json.loads(raw.stdout)
                        valid = raw.returncode == 0
                        if case == "S-06":
                            epoll = read_json(folder/"epoll-truth.json")
                            targets.append(epoll["pid"])
                            gate["epoll_wait_semantics"] = epoll["syscall_name"] == "epoll_pwait" and epoll["calls"] > 0
                            valid &= gate["epoll_wait_semantics"]
                    elif case in ("C-06", "S-08"):
                        raw = subprocess.run([sys.executable, str(validation/"check_negative_truth.py"), "--case-id", case,
                            "--truth", str(truth), "--reference", str(folder/"negative-reference.json"),
                            "--output", str(folder/"truth-gate.json")], capture_output=True, text=True)
                        gate = read_json(folder/"truth-gate.json")
                        valid = raw.returncode == 0 and gate["truth_valid"]
                    elif case in ("C-05", "C05-N"):
                        duration = (t["ended_monotonic_ns"]-t["started_monotonic_ns"])/1e9
                        if case == "C-05":
                            # Same independent workload gate as the reference C-05 runner.
                            conditions = {"futex_wait": t["waits_over_1us"] > 0 and t["average_wait_ns"] >= 50000,
                                          "voluntary_switch_rate": t["voluntary_switches"]/duration >= 750,
                                          "involuntary_switch_rate": t["involuntary_switches"]/duration >= 50}
                        else:
                            conditions = {"sharded_recipe": t["mode"] == "sharded", "actual_operations": t["operations"] > 0,
                                          "low_application_mutex_wait": 0 <= t["average_wait_ns"] < 50000,
                                          "threads_observed": len(set(t["tids"])) >= 2}
                        gate = {"conditions": conditions, "scope": "C05-N uses reference sharded workload, CPU contention label only" if case == "C05-N" else "reference C-05 workload oracle"}
                        valid = all(conditions.values())
                    elif case == "S-09":
                        gate = {"scope": "adapter gate; original S-09 runner only asserts absence",
                                "valid_pid": t.get("pid", 0)>0, "observed_errors": t.get("errors", 0)>0,
                                "bounded_retry_rate": 0<t.get("calls_per_second", 0)<10}
                        valid = all(v for k,v in gate.items() if k != "scope")
                    else:
                        conditions = t["ground_truth_conditions" if case == "C-01" else "scheduler_conditions"]
                        gate = {"conditions": conditions}
                        valid = bool(conditions) and all(conditions.values()) and t["workload_exit_code"] == 0
                    (folder/"truth-gate.json").write_text(json.dumps(gate, ensure_ascii=False, indent=2)+"\n")
                    record["truth_valid"] = valid
                    rows = [json.loads(line) for line in (folder/"metrics.jsonl").read_text().splitlines() if line.strip()]
                    record.update(judge(record["spec"], rows, targets, valid, unsupported="unsupported" in record["spec"]))
                    if record["first_match_monotonic_ns"]:
                        record["time_to_first_match_s"] = (record["first_match_monotonic_ns"]-record["workload_start_monotonic_ns"])/1e9
                    # Root layer is offline and cannot influence the detector/truth result.
                    subprocess.run([sys.executable, str(ROOT/"report/compare_syscall_cpu.py"), "--input", str(folder/"metrics.jsonl"),
                                    "--no-llm", "--output", str(folder/"root-report.json")], check=True)
                except Exception as exc:
                    record.update(status="EXECUTION_ERROR", error=str(exc))
                finally:
                    for child in children:
                        stop(child)
                    stop(monitor)
                    if original is not None:
                        try:
                            setting.write_text(original)
                            record["schedstats_restored"] = setting.read_text().strip() == original.strip()
                            if not record["schedstats_restored"]:
                                record.update(status="EXECUTION_ERROR", error="schedstats restore mismatch")
                        except OSError as exc:
                            record.update(status="EXECUTION_ERROR", error="schedstats restore failed: "+str(exc))
                report["cases"].append(record)
                report["counts"] = dict(Counter(c["status"] for c in report["cases"]))
                save()
                print(label+" "+record["status"], flush=True)
        for case in ("C-07",):
            report["cases"].append({"case_id": case, "status": "UNSUPPORTED", "executed": False,
                                    "reason": spec["cases"][case]["unsupported"]})
        report["execution"] = "completed"
    except Exception as exc:
        report.update(execution="failed", error=str(exc))
    report["active_case"] = None
    report["finished_at"] = dt.datetime.now(dt.timezone.utc).isoformat()
    report["counts"] = dict(Counter(c["status"] for c in report["cases"]))
    save()
    print("REFERENCE_CASE_REPORT="+str(out/"report.json"), flush=True)
    print(json.dumps(report["counts"]), flush=True)
    return int(report["execution"] != "completed" or any(c["status"] in ("FAIL", "EXECUTION_ERROR", "GROUND_TRUTH_FAIL") for c in report["cases"]))


if __name__ == "__main__":
    raise SystemExit(main())
