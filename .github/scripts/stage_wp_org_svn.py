#!/usr/bin/env python3
"""Stage WordPress.org SVN trunk/ and /assets from the public patcherly/ tree.

Mirrors connectors/scripts/build_connector_packages.py WP_ZIP_EXCLUDE_* so trunk
matches what patcherly.zip would contain.

Listing images (SVN top-level /assets: banners, icons, screenshots) come from
patcherly/.wordpress-org/ and are staged with --listing-out. Do not confuse them
with patcherly/assets/ (plugin CSS/JS/img), which belongs in trunk and in the zip.

Usage (from connector-packages repo root):
  python .github/scripts/stage_wp_org_svn.py \\
    --src patcherly --trunk-out /tmp/wp/trunk --version 2.5.1
  python .github/scripts/stage_wp_org_svn.py \\
    --src patcherly --listing-out /tmp/wp/assets
"""
from __future__ import annotations

import argparse
import re
import shutil
import struct
import sys
from pathlib import Path

# Keep in sync with connectors/scripts/build_connector_packages.py
# (paths are relative to the patcherly/ plugin root, not connectors/).
WP_TRUNK_EXCLUDE_PREFIXES = (
    "tests/",
    ".wordpress-org/",
    ".distignore",
    ".editorconfig",
    ".DS_Store",
    "Thumbs.db",
    "node_modules/",
    "vendor/",
    "phpcs.xml.dist",
)
# Zip / trunk also strip WP.org *directory* marketing files if ever dropped at
# plugin root. These are NOT the same as patcherly/assets/ (runtime CSS/JS).
WP_DIR_MARKETING_BASENAME_PREFIXES = (
    "screenshot-",
    "banner-",
    "icon-",
)

LISTING_DIR = ".wordpress-org"
LISTING_MAX_BYTES = 10 * 1024 * 1024
# Names WordPress.org reads; -it / -pt_BR style suffixes localize the image.
LISTING_NAME_RE = re.compile(
    r"^(?:(?P<kind>banner|icon)-(?P<w>\d+)x(?P<h>\d+)|screenshot-\d+)"
    r"(?:-(?P<locale>rtl|[a-z]{2,3}(?:_[A-Za-z]+)*))?\.(?:png|jpg)$"
)
LISTING_SIZES = {
    "banner": {(772, 250), (1544, 500)},
    "icon": {(128, 128), (256, 256)},
}
# The sync deletes whatever is not in the folder, so refuse an incomplete one.
LISTING_REQUIRED = ("banner-772x250", "icon-128x128", "screenshot-1")

STABLE_TAG_RE = re.compile(r"^Stable tag:\s*(\S+)\s*$", re.IGNORECASE | re.MULTILINE)
VERSION_HEADER_RE = re.compile(r"^\s*\*\s*Version:\s*(\S+)\s*$", re.IGNORECASE | re.MULTILINE)


def _fail(msg: str) -> None:
    print(f"::error::{msg}", file=sys.stderr)
    sys.exit(1)


def _is_dir_marketing_file(rel: str) -> bool:
    """True for WP.org listing images at plugin root — never for assets/js|css|img."""
    parts = rel.split("/")
    if len(parts) != 1:
        return False
    base = parts[0]
    return any(base.startswith(p) for p in WP_DIR_MARKETING_BASENAME_PREFIXES)


def _exclude_from_trunk(rel: str) -> bool:
    if ".git" in rel.split("/"):
        return True
    for prefix in WP_TRUNK_EXCLUDE_PREFIXES:
        if rel == prefix.rstrip("/") or rel.startswith(prefix):
            return True
    if _is_dir_marketing_file(rel):
        return True
    return False


def _reset_dir(path: Path) -> None:
    if path.exists():
        shutil.rmtree(path)
    path.mkdir(parents=True)


def stage(src: Path, trunk_out: Path) -> int:
    if not src.is_dir():
        _fail(f"Plugin source not found: {src}")
    _reset_dir(trunk_out)

    trunk_n = 0
    for path in sorted(src.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(src).as_posix()
        if _exclude_from_trunk(rel):
            continue
        dest = trunk_out / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, dest)
        trunk_n += 1
    return trunk_n


def _image_size(path: Path) -> tuple[int, int] | None:
    """Pixel size from a PNG or JPEG header, None when the file is neither."""
    data = path.read_bytes()
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return struct.unpack(">II", data[16:24])
    if not data.startswith(b"\xff\xd8"):
        return None
    pos = 2
    while pos + 9 <= len(data) and data[pos] == 0xFF:
        marker = data[pos + 1]
        if 0xC0 <= marker <= 0xCF and marker not in (0xC4, 0xC8, 0xCC):
            height, width = struct.unpack(">HH", data[pos + 5 : pos + 9])
            return width, height
        pos += 2 + struct.unpack(">H", data[pos + 2 : pos + 4])[0]
    return None


def stage_listing(src: Path, listing_out: Path) -> int:
    """Validate and copy the listing images; any problem fails the publish."""
    folder = src / LISTING_DIR
    if not folder.is_dir():
        _fail(f"Listing images folder not found: {folder}")
    files = sorted(folder.iterdir())
    for path in files:
        if path.name == "icon.svg":
            continue
        match = LISTING_NAME_RE.match(path.name)
        if not path.is_file() or not match:
            _fail(f"{LISTING_DIR}/{path.name}: not a WordPress.org listing image name")
        if path.stat().st_size > LISTING_MAX_BYTES:
            _fail(f"{LISTING_DIR}/{path.name}: over 10 MB")
        size = _image_size(path)
        if size is None:
            _fail(f"{LISTING_DIR}/{path.name}: not a valid PNG or JPEG")
        if match["kind"]:
            named = (int(match["w"]), int(match["h"]))
            if named not in LISTING_SIZES[match["kind"]] or size != named:
                _fail(f"{LISTING_DIR}/{path.name}: image is {size[0]}x{size[1]}")
    stems = [path.stem for path in files]
    if len(stems) != len(set(stems)):
        _fail(f"{LISTING_DIR}: the same image exists as both png and jpg")
    missing = [name for name in LISTING_REQUIRED if name not in stems]
    if missing:
        _fail(f"{LISTING_DIR}: missing {', '.join(missing)}")

    _reset_dir(listing_out)
    for path in files:
        shutil.copy2(path, listing_out / path.name)
    return len(files)


def _read_stable_tag(trunk: Path) -> str:
    readme = trunk / "readme.txt"
    if not readme.is_file():
        _fail("trunk/readme.txt missing after staging")
    text = readme.read_text(encoding="utf-8", errors="replace")
    match = STABLE_TAG_RE.search(text)
    if not match:
        _fail("Stable tag not found in trunk/readme.txt")
    return match.group(1).strip()


def _read_plugin_version(trunk: Path) -> str:
    main = trunk / "patcherly.php"
    if not main.is_file():
        _fail("trunk/patcherly.php missing after staging")
    text = main.read_text(encoding="utf-8", errors="replace")
    match = VERSION_HEADER_RE.search(text)
    if not match:
        _fail("Version header not found in trunk/patcherly.php")
    return match.group(1).strip()


def main() -> None:
    parser = argparse.ArgumentParser(description="Stage WP.org SVN trunk or /assets from patcherly/")
    parser.add_argument("--src", type=Path, default=Path("patcherly"))
    parser.add_argument("--trunk-out", type=Path)
    parser.add_argument("--listing-out", type=Path)
    parser.add_argument("--version", default="", help="Expected RELEASE_VER (Stable tag + plugin Version)")
    args = parser.parse_args()
    if not args.trunk_out and not args.listing_out:
        parser.error("pass --trunk-out and/or --listing-out")

    if args.listing_out:
        listing_n = stage_listing(args.src.resolve(), args.listing_out.resolve())
        print(f"[SUCCESS] Staged WP.org listing images: {listing_n} files")
    if not args.trunk_out:
        return

    trunk_n = stage(args.src.resolve(), args.trunk_out.resolve())
    stable = _read_stable_tag(args.trunk_out.resolve())
    plugin_ver = _read_plugin_version(args.trunk_out.resolve())

    # WP.org serves /tags/<Stable Tag>/ — "trunk" is discouraged and breaks new plugins.
    if stable.lower() == "trunk":
        _fail(
            'readme Stable tag must be a version number (e.g. 2.5.1), not "trunk". '
            "Trunk always holds the latest files; Stable Tag points at tags/<ver>."
        )

    if args.version:
        expected = args.version.strip()
        if stable != expected:
            _fail(f"readme Stable tag {stable!r} != requested RELEASE_VER {expected!r}")
        if plugin_ver != expected:
            _fail(f"patcherly.php Version {plugin_ver!r} != requested RELEASE_VER {expected!r}")

    if not (args.trunk_out / "patcherly.php").is_file():
        _fail("Main plugin file must live at trunk/patcherly.php (not trunk/patcherly/…)")

    # Sanity: plugin runtime assets must ship in trunk
    if not (args.trunk_out / "assets").is_dir():
        _fail("trunk/assets/ missing — plugin CSS/JS belong in the plugin zip / SVN trunk")

    print(f"[SUCCESS] Staged WP.org trunk: {trunk_n} files")
    print(f"  trunk={args.trunk_out}")
    print(f"  Stable tag={stable} Version={plugin_ver}")


if __name__ == "__main__":
    main()
