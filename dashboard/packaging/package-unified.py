"""将 openEuler 构建的统一 RPM 和公开启动文件打成 Windows 分发包。"""
from hashlib import sha256
from pathlib import Path
import sys
from zipfile import ZipFile, ZIP_DEFLATED

here = Path(__file__).resolve().parents[1] / "unified"
rpm = Path(sys.argv[1])
spec = Path(__file__).with_name("osmedic-unified.spec").read_text(encoding="utf-8")
fields = dict(line.split(": ", 1) for line in spec.splitlines() if ": " in line)
package_id = "{Name}-{Version}-{Release}.{ExclusiveArch}".format_map(fields)
if rpm.name != package_id + ".rpm":
    sys.exit("请提供 build-unified.sh 生成的对应版本 RPM")
payload = rpm.read_bytes()
output = Path(sys.argv[2]) if len(sys.argv) > 2 else Path(__file__).with_name("OSMedic运行安装包.zip")
with ZipFile(output, "w", compression=ZIP_DEFLATED) as archive:
    archive.writestr("OSMedic/osmedic-unified.rpm", payload)
    archive.writestr("OSMedic/runtime.sha256", sha256(payload).hexdigest() + "\r\n")
    for filename, name in [("Start.cmd", "启动 OSMedic.cmd"), ("Uninstall.cmd", "卸载 OSMedic.cmd"),
                           ("Launch.ps1", "Launch.ps1"), ("使用说明.txt", "使用说明.txt")]:
        body = (here / filename).read_text(encoding="utf-8-sig").replace("\n", "\r\n")
        if filename == "Launch.ps1":
            # 展示名称保持不变，内部按 RPM 标识决定是否需要更新。
            if body.count("@OSMEDIC_PACKAGE_ID@") != 1:
                sys.exit("启动器缺少安装包标识占位符")
            body = body.replace("@OSMEDIC_PACKAGE_ID@", package_id)
        archive.writestr("OSMedic/" + name, body.encode("ascii" if name.endswith(".cmd") else "utf-8-sig"))
