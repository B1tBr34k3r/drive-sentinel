"""Cross-platform executable builder (native binary via PyInstaller + universal .pyz zipapp)."""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
import zipapp

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DIST_DIR = os.path.join(ROOT, "dist")
BUILD_DIR = os.path.join(ROOT, "build")
WEB_DIR = os.path.join(ROOT, "drive_sentinel", "web")


def generate_icon(ico_path: str, png_path: str) -> bool:
    """Generate a clean Shield-Pulse app icon if Pillow is available."""
    try:
        from PIL import Image, ImageDraw
    except ImportError:
        return False

    size = 256
    img = Image.new("RGBA", (size, size), (11, 15, 23, 0))
    draw = ImageDraw.Draw(img)

    # Rounded dark badge background
    draw.rounded_rectangle([12, 12, size - 12, size - 12], radius=52, fill=(17, 24, 39, 255), outline=(56, 189, 248, 220), width=8)

    # Shield polygon
    shield = [
        (128, 38),
        (206, 66),
        (206, 128),
        (194, 174),
        (162, 204),
        (128, 222),
        (94, 204),
        (62, 174),
        (50, 128),
        (50, 66),
    ]
    draw.polygon(shield, fill=(21, 30, 46, 255), outline=(56, 189, 248, 255))
    draw.line(shield + [shield[0]], fill=(56, 189, 248, 255), width=8, joint="curve")

    # Coral I/O pulse line
    pulse = [(68, 132), (96, 132), (112, 92), (132, 168), (150, 112), (166, 132), (188, 132)]
    draw.line(pulse, fill=(255, 93, 108, 255), width=11, joint="curve")

    img.save(png_path, format="PNG")
    img.save(ico_path, format="ICO", sizes=[(16, 16), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
    return True


def build_zipapp() -> str:
    """Build a portable zero-dependency .pyz executable that runs on any OS with Python 3.10+."""
    os.makedirs(DIST_DIR, exist_ok=True)
    out_pyz = os.path.join(DIST_DIR, "drive-sentinel.pyz")
    with tempfile.TemporaryDirectory() as stage:
        pkg_dst = os.path.join(stage, "drive_sentinel")
        shutil.copytree(
            os.path.join(ROOT, "drive_sentinel"),
            pkg_dst,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"),
        )
        main_py = os.path.join(stage, "__main__.py")
        with open(main_py, "w", encoding="utf-8") as f:
            f.write("import sys\nfrom drive_sentinel.cli import main\nsys.exit(main())\n")
        zipapp.create_archive(
            stage,
            target=out_pyz,
            interpreter="/usr/bin/env python3",
            compressed=True,
        )
    if sys.platform != "win32":
        os.chmod(out_pyz, 0o755)
    return out_pyz


def build_native(console: bool = False) -> str:
    """Build a single-file native OS executable via PyInstaller."""
    os.makedirs(DIST_DIR, exist_ok=True)
    ico_path = os.path.join(WEB_DIR, "icon.ico")
    png_path = os.path.join(WEB_DIR, "icon.png")
    has_icon = (os.path.isfile(ico_path) and os.path.isfile(png_path)) or generate_icon(ico_path, png_path)

    sep = ";" if sys.platform == "win32" else ":"
    name = "DriveSentinel" if sys.platform in ("win32", "darwin") else "drive-sentinel"
    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--name",
        name,
        "--distpath",
        DIST_DIR,
        "--workpath",
        BUILD_DIR,
        "--specpath",
        BUILD_DIR,
        "--collect-submodules",
        "drive_sentinel",
        "--add-data",
        f"{WEB_DIR}{sep}drive_sentinel/web",
    ]
    if not console and sys.platform in ("win32", "darwin"):
        cmd.append("--noconsole")
    if has_icon and sys.platform == "win32":
        cmd.extend(["--icon", ico_path])
    elif has_icon and sys.platform == "darwin":
        cmd.extend(["--icon", png_path])

    cmd.append(os.path.join(ROOT, "run.py"))
    res = subprocess.run(cmd, cwd=ROOT, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"PyInstaller failed with exit code {res.returncode}")

    exe_name = f"{name}.exe" if sys.platform == "win32" else name
    return os.path.join(DIST_DIR, exe_name)


def main() -> int:
    parser = argparse.ArgumentParser(description="Build standalone Drive Sentinel executables.")
    parser.add_argument("--zipapp-only", action="store_true", help="Build only the portable .pyz executable")
    parser.add_argument("--console", action="store_true", help="Keep console window visible in native build")
    args = parser.parse_args()

    pyz = build_zipapp()
    print(f"Built universal zipapp: {pyz}")

    if not args.zipapp_only:
        exe = build_native(console=args.console)
        print(f"Built native executable: {exe}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
