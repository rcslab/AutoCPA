#!/usr/bin/env python3

"""Install, patch, and build Ghidra for the bcpi analysis pipeline."""
"""Warning: THIS FILE IS COMPLETELY AND UTTERLY VIBE CODED, USE AT YOUR OWN RISK."""

import argparse
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

REPO = "NationalSecurityAgency/ghidra"
API = f"https://api.github.com/repos/{REPO}/releases"
SCRIPT_DIR = Path(__file__).resolve().parent
USER_AGENT = "bcpi-ghidra-installer"
ASSET_RE = re.compile(r"^ghidra_(.+?)_PUBLIC_\d{8}\.zip$")


def github_json(url):
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": USER_AGENT,
        },
    )
    with urllib.request.urlopen(req) as resp:
        return json.load(resp)


def fetch_releases():
    releases = []
    page = 1
    while True:
        try:
            data = github_json(f"{API}?per_page=100&page={page}")
        except urllib.error.HTTPError as exc:
            sys.exit(f"error: failed to query GitHub: {exc}")
        except urllib.error.URLError as exc:
            sys.exit(f"error: failed to reach GitHub: {exc.reason}")
        if not isinstance(data, list) or not data:
            break
        releases.extend(data)
        page += 1
    return releases


def version_of(name):
    match = ASSET_RE.match(name)
    return match.group(1) if match else None


def version_key(version):
    return tuple(
        int(part) if part.isdigit() else 0 for part in version.split(".")
    )


def available_versions():
    versions = set()
    for release in fetch_releases():
        for asset in release.get("assets", []):
            version = version_of(asset.get("name", ""))
            if version:
                versions.add(version)
    return sorted(versions, key=version_key, reverse=True)


def release_asset_url(version):
    """Return the download URL of a release.  None means the latest one."""
    if version:
        endpoint = f"{API}/tags/Ghidra_{version}_build"
    else:
        endpoint = f"{API}/latest"

    try:
        data = github_json(endpoint)
    except urllib.error.HTTPError as exc:
        what = f"version {version}" if version else "the latest release"
        sys.exit(f"error: failed to query GitHub for {what}: {exc}")
    except urllib.error.URLError as exc:
        sys.exit(f"error: failed to reach GitHub: {exc.reason}")

    for asset in data.get("assets", []):
        name = asset.get("name", "")
        if name.startswith("ghidra_") and name.endswith(".zip"):
            return asset["browser_download_url"]
    return None


def download(url, dest):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req) as resp, open(dest, "wb") as out:
        shutil.copyfileobj(resp, out)


def extract_zip(zip_path, dest):
    """Extract a zip, restoring Unix modes and symlinks from the archive.

    zipfile does not apply the Unix metadata, so do it by hand; Ghidra ships
    executable scripts that would otherwise lose their +x bit.
    """
    dest = Path(dest)
    with zipfile.ZipFile(zip_path) as zf:
        for info in zf.infolist():
            path = Path(zf.extract(info, dest))
            raw = info.external_attr >> 16
            if not raw:
                continue
            if stat.S_ISLNK(raw):
                target = path.read_text()
                path.unlink()
                os.symlink(target, path)
            else:
                os.chmod(path, raw & 0o7777)


def install_release(zip_path, target):
    """Extract a release zip directly into target, dropping the archive's
    single top-level directory (e.g. ghidra_12.2_PUBLIC/)."""
    with tempfile.TemporaryDirectory() as tmp:
        staged = Path(tmp) / "staged"
        extract_zip(zip_path, staged)
        entries = list(staged.iterdir())
        if len(entries) == 1 and entries[0].is_dir():
            src = entries[0]
        else:
            src = staged
        shutil.copytree(src, target, dirs_exist_ok=True, symlinks=True)


def ghidra_root(directory):
    """Return the directory containing Ghidra/, or None."""
    root = Path(directory)
    if (root / "Ghidra").is_dir():
        return root
    for child in sorted(root.glob("ghidra_*")):
        if (child / "Ghidra").is_dir():
            return child
    return None


def require_root(directory):
    if not directory:
        sys.exit("error: directory must not be empty")
    root = ghidra_root(directory)
    if root is None:
        sys.exit(f"error: no Ghidra installation found under '{directory}'")
    return root


def run(cmd, **kwargs):
    try:
        subprocess.run(cmd, check=True, **kwargs)
    except FileNotFoundError:
        sys.exit(f"error: '{cmd[0]}' was not found")
    except subprocess.CalledProcessError as exc:
        joined = " ".join(map(str, cmd))
        sys.exit(f"error: command failed ({exc.returncode}): {joined}")


def print_versions(stream=sys.stderr):
    versions = available_versions()
    if versions:
        print("\navailable versions:", file=stream)
        for version in versions:
            print(f"  {version}", file=stream)


def cmd_list():
    versions = available_versions()
    if not versions:
        sys.exit("error: no releases found")
    for version in versions:
        print(version)


def cmd_install(directory, version):
    if not directory:
        print("usage: ghidra install [--version VERSION] <dir>", file=sys.stderr)
        print_versions()
        sys.exit(1)

    url = release_asset_url(version)
    if url is None:
        suffix = f" for version {version}" if version else ""
        sys.exit(f"error: no Ghidra release found{suffix}")

    target = Path(directory).resolve()
    target.mkdir(parents=True, exist_ok=True)

    print(f"Downloading {url}")
    with tempfile.TemporaryDirectory() as tmp:
        zip_path = Path(tmp) / "ghidra.zip"
        download(url, zip_path)
        print(f"Extracting into {target}")
        install_release(zip_path, target)


def cmd_patch(patch_dir, directory):
    if not patch_dir:
        sys.exit("error: patch directory must not be empty")
    root = require_root(directory)
    patches = sorted(Path(patch_dir).glob("*.patch"))
    if not patches:
        sys.exit(f"error: no .patch files found in '{patch_dir}'")

    for patch in patches:
        print(f"Applying {patch.name}")
        with open(patch, "rb") as stdin:
            run(["patch", "-p1"], cwd=root, stdin=stdin)


def cmd_compile(directory):
    root = require_root(directory)

    print("Building Ghidra decompiler")
    os_name = platform.system().lower()
    machine = platform.machine().lower()
    if machine == "amd64":
        machine = "x86_64"

    cc = "clang"
    cxx = "clang++"
    if os_name == "freebsd":
        cc += " -I/usr/local/include"
        cxx += " -I/usr/local/include"

    jobs = [shutil.which("gmake") or "make"]
    if os.cpu_count():
        jobs.append(f"-j{os.cpu_count()}")

    src = root / "Ghidra/Features/Decompiler/src/decompile/cpp"
    (src / "ghi_opt").mkdir(parents=True, exist_ok=True)
    (src / "sla_opt").mkdir(parents=True, exist_ok=True)

    for target in ("ghidra_opt", "sleigh_opt"):
        run([*jobs, "-C", str(src), target, f"CC={cc}", f"CXX={cxx}"])

    out = root / f"Ghidra/Features/Decompiler/os/{os_name}_{machine}"
    out.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src / "ghidra_opt", out / "decompile")
    shutil.copy2(src / "sleigh_opt", out / "sleigh")


def main():
    parser = argparse.ArgumentParser(
        prog="ghidra",
        description="Install, patch, and build Ghidra.",
        epilog=(
            "The latest release is installed by default; use --version to pick "
            "a specific release (e.g. 12.2), or run 'ghidra list' to see them."
        ),
    )
    sub = parser.add_subparsers(dest="command")

    p_install = sub.add_parser("install", help="download and extract a release")
    p_install.add_argument("dir", nargs="?")
    p_install.add_argument(
        "--version",
        help="release version without date, e.g. 12.2 (default: latest)",
    )

    p_patch = sub.add_parser("patch", help="apply *.patch files")
    p_patch.add_argument("patch_dir")
    p_patch.add_argument("dir")

    p_compile = sub.add_parser("compile", help="build the decompiler")
    p_compile.add_argument("dir")

    sub.add_parser("list", help="list available release versions")

    args = parser.parse_args()

    if args.command is None:
        parser.print_help(sys.stderr)
        sys.exit(1)
    elif args.command == "install":
        cmd_install(args.dir, args.version or os.environ.get("VERSION"))
    elif args.command == "patch":
        cmd_patch(args.patch_dir, args.dir)
    elif args.command == "compile":
        cmd_compile(args.dir)
    else:
        cmd_list()


if __name__ == "__main__":
    main()
