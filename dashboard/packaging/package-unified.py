"""将 openEuler 构建的统一 RPM 和公开启动文件打成 Windows 分发包。"""
from hashlib import sha256
from pathlib import Path
import sys
from zipfile import ZipFile, ZIP_DEFLATED

here = Path(__file__).resolve().parents[1] / "unified"
rpm = Path(sys.argv[1])
if rpm.name != "osmedic-unified-1.0.4-1.x86_64.rpm":
    sys.exit("请提供 build-unified.sh 生成的对应版本 RPM")
payload = rpm.read_bytes()
with ZipFile(sys.argv[2], "w", compression=ZIP_DEFLATED) as archive:
    archive.writestr("OSMedic/" + rpm.name, payload)
    archive.writestr("OSMedic/runtime.sha256", sha256(payload).hexdigest() + "\r\n")
    for filename, name in [("Start.cmd", "启动 OSMedic.cmd"), ("Uninstall.cmd", "卸载 OSMedic.cmd"),
                           ("Launch.ps1", "Launch.ps1"), ("使用说明.txt", "使用说明.txt")]:
        body = (here / filename).read_text(encoding="utf-8-sig").replace("\n", "\r\n")
        archive.writestr("OSMedic/" + name, body.encode("ascii" if name.endswith(".cmd") else "utf-8-sig"))
