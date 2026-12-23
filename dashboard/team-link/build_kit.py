"""Create a portable kit on the VM. Only these five named inputs may be shared."""
from hashlib import sha256
from pathlib import Path
import re
import subprocess
import sys
from tempfile import NamedTemporaryFile
from zipfile import ZipFile, ZipInfo, ZIP_DEFLATED

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def build(state, rpm_path):
    if rpm_path == "auto":
        matches = list((ROOT / "output/packages").glob("osmedic-agent-*.x86_64.rpm"))
        if len(matches) != 1:
            raise SystemExit("Build one agent RPM or set rpmPath to an absolute path.")
        rpm = matches[0]
    else:
        rpm = Path(rpm_path)
    if not re.fullmatch(r"osmedic-agent-[a-zA-Z0-9._+-]+\.x86_64\.rpm", rpm.name):
        raise SystemExit("Expected an osmedic-agent x86_64 RPM.")
    info = subprocess.check_output(["rpm", "-qp", "--qf", "%{NAME}.%{ARCH}", str(rpm)], text=True)
    if info != "osmedic-agent.x86_64":
        raise SystemExit("Unexpected RPM metadata.")
    ca = (state / "authority/ca.crt").read_bytes()
    if not re.fullmatch(rb"-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\s*", ca):
        raise SystemExit("Expected a single public CA certificate.")
    payload = rpm.read_bytes()
    installer = (HERE / "join.sh").read_bytes()
    if installer.count(b"@RPM_SHA256@") != 1:
        raise SystemExit("Invalid installer template.")
    archive = state / "OSMedic-Team.zip"
    with NamedTemporaryFile(dir=state, delete=False) as tmp:
        with ZipFile(tmp, "w") as kit:
            def add(name, content):
                kit.writestr(ZipInfo(name), content, compress_type=ZIP_DEFLATED)

            add(rpm.name, payload)
            add("team-ca.crt", ca)
            add("join.sh", installer.replace(b"@RPM_SHA256@", sha256(payload).hexdigest().encode()))
            add("connect.py", (HERE / "connect.py").read_bytes())
            add("README.txt", (ROOT / "docs/过程性文档/team-link.txt").read_bytes())
    Path(tmp.name).replace(archive)
    print(sha256(archive.read_bytes()).hexdigest())


if __name__ == "__main__":
    build(Path(sys.argv[1]), sys.argv[2])
