"""Exercise process turnover with bounded concurrency and modest anonymous memory.

Run from the project root on openEuler after make, as root. Optional second
loader must use the same BPF object and health layout (no-reclaim control).
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time


def churn():
    # Only one short-lived child at a time. Spread the cohort across windows.
    for i in range(4608):
        child = os.fork()
        if child == 0:
            buf = bytearray(65536)
            for j in range(0, len(buf), 4096):
                buf[j] = 1
            os._exit(0)
        _, status = os.waitpid(child, 0)
        if status:
            raise RuntimeError(status)
        print(child, flush=True)
        if (i + 1) % 384 == 0:
            time.sleep(1)


def run(loaders):
    with tempfile.TemporaryDirectory() as tmp:
        jobs = {}
        try:
            for name, binary in loaders.items():
                with (Path(tmp) / name).open("x") as output:
                    jobs[name] = subprocess.Popen(
                        [binary, "--duration", "90"], stdout=output)
            time.sleep(1.5)
            if any(p.poll() is not None for p in jobs.values()):
                raise RuntimeError("failed to attach")
            command = [sys.executable, __file__, "--children"]
            if os.getenv("SUDO_USER"):
                command = ["runuser", "-u", os.environ["SUDO_USER"], "--", *command]
            children = list(map(int, subprocess.check_output(command, timeout=75).split()))
            assert len(set(children)) == len(children) == 4608
            time.sleep(3)
            if any(p.poll() is not None for p in jobs.values()):
                raise RuntimeError("monitor exited during test")
        finally:
            for p in jobs.values():
                if p.poll() is None:
                    p.terminate()
            for p in jobs.values():
                p.wait(timeout=8)
        result = {}
        for name, p in jobs.items():
            seen = set()
            health = None
            with (Path(tmp) / name).open() as stream:
                for row in map(json.loads, stream):
                    if row.get("type") == "health":
                        health = row
                    if row.get("event") == "mem_metric" and row["faults"] > 0:
                        seen.add(row["pid"])
            assert p.returncode == 0 and health is not None
            result[name] = dict(children=len(children),
                                observed=len(seen.intersection(children)),
                                last_512=len(seen.intersection(children[-512:])),
                                health=health)
        print(json.dumps(result), flush=True)
        new = result["fixed"]
        if new["observed"] != len(children) or any(new["health"][k] for k in
                ("tracking_failures", "aggregation_dropped", "ringbuf_dropped")):
            raise SystemExit(1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--children", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--control")
    args = parser.parse_args()
    if args.children:
        churn()
    else:
        monitors = {"fixed": "build/mem_pressure"}
        if args.control:
            monitors["control"] = args.control
        run(monitors)
