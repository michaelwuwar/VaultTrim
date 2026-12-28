#!/usr/bin/env python3
"""Build dual-architecture TerraMaster TOS 7 single-package Debs for VaultTrim."""
import argparse
import hashlib
import io
import json
import lzma
from pathlib import Path, PurePosixPath
import tarfile

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
UI_DIR = PROJECT / "ui"
ASSETS = ("app.js", "index.html", "style.css", "vaulttrim.svg")
TARGETS = {
    "amd64": ("x86_64", "vaulttrim"),
    "arm64": ("aarch64", "vaulttrim-arm64"),
}
LANGUAGES = (
    "zh-cn zh-hk en-us ko-kr ja-jp de-de fr-fr it-it es-es hu-hu pl-pl tr-tr ru-ru pt-pt "
    "cs-cz da-dk nl-nl nb-no sv-se el-gr ro-ro th-th vi-vn id-id ar-sa he-il"
).split()


def read_text_lf(p: Path) -> bytes:
    return p.read_text(encoding="utf-8-sig").replace("\r\n", "\n").replace("\r", "\n").encode("utf-8")


def tar_bytes(files: dict, *, web: bool = False) -> bytes:
    buf = io.BytesIO()
    parents = {p.as_posix() for name in files for p in PurePosixPath(name).parents if str(p) != "."}
    names = sorted(parents | set(files))
    with tarfile.open(fileobj=buf, mode="w:bz2" if web else "w", format=tarfile.GNU_FORMAT) as archive:
        for name in names:
            item = tarfile.TarInfo("./" + name)
            item.uid = item.gid = 0
            item.mtime = 0
            item.uname = item.gname = "root"
            if name in parents:
                item.type, item.mode = tarfile.DIRTYPE, 0o755
                archive.addfile(item)
            else:
                item.mode, content = files[name]
                item.size = len(content)
                archive.addfile(item, io.BytesIO(content))
    return buf.getvalue()


def deb_bytes(control: dict, files: dict) -> bytes:
    out = io.BytesIO()
    out.write(b"!<arch>\n")
    for name, body in (
        ("debian-binary", b"2.0\n"),
        ("control.tar.xz", control),
        ("data.tar.xz", files),
    ):
        if isinstance(body, dict):
            body = lzma.compress(tar_bytes(body), format=lzma.FORMAT_XZ, preset=3)
        header = f"{name:<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(body):<10}`\n"
        out.write(header.encode("ascii"))
        out.write(body)
        if len(body) % 2:
            out.write(b"\n")
    return out.getvalue()


def lang_file(publisher: str) -> bytes:
    en = (
        "VaultTrim",
        "Read-only NAS storage hotspot analyzer and three-stage SHA-256 exact duplicate file auditor.",
        "Initial 1.0.0 release with 3-stage deduplication, folder/extension hotspots and CSV/JSON export.",
        "Strictly read-only service over authorized directories. Never modifies or deletes user files.",
    )
    zh = (
        "空间洞察 VaultTrim",
        "全程只读的 NAS 空间热点分析与三阶段 SHA-256 精确重复文件审计工具。",
        "1.0.0 首发：支持三阶段精确查重、目录与类型占比排行、陈旧大文件检索及 CSV/JSON 导出。",
        "服务仅只读扫描管理员授权目录，绝不自动删除或修改任何用户文件。",
    )
    sections = []
    for tag in LANGUAGES:
        name, desc, note, imp = zh if tag == "zh-cn" else en
        sections.append(
            f'[{tag}]\nname = "{name}"\nauth = "{publisher}"\n'
            f'descript = "{desc}"\nrelease_note = "{note}"\nimportant = "{imp}"\n'
        )
    return "\n".join(sections).encode("utf-8")


def render_tpl(name: str, app: str, web_bytes: bytes, assets: dict) -> bytes:
    src = read_text_lf(HERE / "templates" / name).decode("utf-8")
    cleanup = "\n".join(
        f"        remove_asset {k} {hashlib.sha256(assets[k][1]).hexdigest()}" for k in ASSETS
    )
    return (
        src.replace("@ID@", app)
        .replace("@WEB_SHA@", hashlib.sha256(web_bytes).hexdigest())
        .replace("@ASSETS@", " ".join(ASSETS))
        .replace("@REMOVE_ASSETS@", cleanup)
    ).encode("utf-8")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--amd64", required=True, type=Path)
    p.add_argument("--arm64", required=True, type=Path)
    p.add_argument("--out", required=True, type=Path)
    p.add_argument("--version", default="1.0.0")
    p.add_argument("--publisher", default="michaelwu")
    p.add_argument("--maintainer-email", default="warlinestudio@gmail.com")
    p.add_argument("--help-url", default="https://github.com/michaelwuwar/VaultTrim/blob/v1.0.0/docs/guide.md")
    args = p.parse_args()

    assets = {name: (0o644, read_text_lf(UI_DIR / name)) for name in ASSETS}
    web_archive = tar_bytes(assets, web=True)
    icon_bytes = assets["vaulttrim.svg"][1]

    common = {
        "CHANGELOG.md": (0o644, read_text_lf(PROJECT / "CHANGELOG.md")),
        "licenses/LICENSE": (0o644, read_text_lf(PROJECT / "LICENSE")),
        "licenses/NOTICE": (0o644, read_text_lf(HERE / "NOTICE")),
        "licenses/Go-LICENSE.txt": (0o644, read_text_lf(HERE / "Go-LICENSE.txt")),
        "licenses/FrameLedger-LICENSE.txt": (0o644, read_text_lf(HERE / "FrameLedger-LICENSE.txt")),
        "depends/etc/roots.json": (0o600, b"[]\n"),
        "webui.bz2": (0o644, web_archive),
    }

    args.out.mkdir(parents=True, exist_ok=True)
    for arch, (platform, app) in TARGETS.items():
        binary = getattr(args, arch).read_bytes()
        assert binary[:7] == b"\x7fELF\x02\x01\x01", f"Not Linux 64-bit ELF: {arch}"
        base = f"usr/local/{app}/"
        config = {
            "id": app,
            "package": app,
            "system_id": app,
            "user": app,
            "application_type": "deb",
            "platform": platform,
            "version": args.version,
            "publisher": args.publisher,
            "icon": f"/images/icons/{app}.svg",
            "help": args.help_url,
            "beta": False,
            "low_version": "7.0",
            "category": ["Utilities"],
            "exec": True,
            "type": "iframe",
            "path": f"/{app}/",
            "width": 1180,
            "height": 760,
            "resize": True,
            "maxmin": True,
            "allow_open_in_mobile": False,
            "relation": [],
        }
        payload = {
            **common,
            "config.ini": (0o644, (json.dumps(config, ensure_ascii=False, indent=2) + "\n").encode("utf-8")),
            f"{app}.lang": (0o644, lang_file(args.publisher)),
            f"images/icons/{app}.svg": (0o644, icon_bytes),
            "bin/vaulttrim": (0o755, binary),
            f"init.d/{app}.service": (0o644, render_tpl("app.service", app, web_archive, assets)),
        }
        files = {base + k: v for k, v in payload.items()}
        control_txt = (
            f"Package: {app}\n"
            f"Version: {args.version}\n"
            f"Architecture: {arch}\n"
            f"Section: utils\n"
            f"Priority: optional\n"
            f"Maintainer: {args.publisher} <{args.maintainer_email}>\n"
            f"Depends: systemd, bzip2\n"
            f"Description: read-only storage and duplicate auditor for TOS 7\n"
            f" Analyze folder and file-type space hotspots and detect exact duplicates\n"
            f" via a three-stage SHA-256 pipeline without modifying user files.\n"
        )
        controls = {n: (0o755, render_tpl(n, app, web_archive, assets)) for n in ("postinst", "prerm", "postrm")}
        controls["control"] = (0o644, control_txt.encode("utf-8"))
        controls["conffiles"] = (0o644, f"/{base}depends/etc/roots.json\n".encode("utf-8"))
        sums = [
            hashlib.md5(data, usedforsecurity=False).hexdigest() + "  " + name + "\n"
            for name, (_, data) in sorted(files.items())
        ]
        controls["md5sums"] = (0o644, "".join(sums).encode("utf-8"))

        deb_name = f"{app}_{platform}.deb"
        body = deb_bytes(controls, files)
        (args.out / deb_name).write_bytes(body)
        digest = hashlib.sha256(body).hexdigest()
        (args.out / (deb_name + ".sha256")).write_text(f"{digest}  {deb_name}\n", encoding="utf-8")
        print(f"{digest}  {deb_name} ({len(body)} bytes)")


if __name__ == "__main__":
    main()
