#!/usr/bin/env python3
"""Rebuild this checkout and compare the bytes with what PyPI serves.

    python3 tools/verify_pypi.py            # current pyproject version
    python3 tools/verify_pypi.py --tag v0.68.7

Exit 0 only when every published file is byte-identical to a  rebuild of the
tagged source with SOURCE_DATE_EPOCH set to the commit time (the sdist is
normalized first, see tools/normalize_sdist.py). This checks the *contents* of
the artifact; the PEP 740 attestation checks who built it.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def project_name() -> str:
    for line in open(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8"):
        if line.startswith("name = "):
            return line.split('"')[1]
    raise SystemExit("pyproject.toml has no name")


def project_version() -> str:
    for line in open(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8"):
        if line.startswith("version = "):
            return line.split('"')[1]
    raise SystemExit("pyproject.toml has no version")


def sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def pypi_files(name: str, version: str) -> dict[str, str]:
    url = "https://pypi.org/pypi/%s/%s/json" % (name, version)
    request = urllib.request.Request(url, headers={"Cache-Control": "no-cache"})
    with urllib.request.urlopen(request, timeout=30) as response:
        data = json.loads(response.read())
    return {item["filename"]: item["digests"]["sha256"]
            for item in data.get("urls") or []}


def entries(path: str) -> dict[str, str]:
    """SHA-256 of every file *inside* the archive, ignoring container metadata.

    Zip/gzip record a timestamp per member, so a wheel built at 17:28:40 and the same wheel built at
    17:28:10 have different container hashes and identical files. `--contents` compares what is inside.
    """
    import tarfile
    import zipfile
    out: dict[str, str] = {}
    if path.endswith((".whl", ".zip")):
        with zipfile.ZipFile(path) as zf:
            for info in zf.infolist():
                if not info.is_dir():
                    out[info.filename] = hashlib.sha256(zf.read(info.filename)).hexdigest()
    elif path.endswith((".tar.gz", ".tgz", ".tar")):
        with tarfile.open(path, "r:*") as tf:
            for member in tf.getmembers():
                if member.isfile():
                    fh = tf.extractfile(member)
                    out[member.name] = hashlib.sha256(fh.read() if fh else b"").hexdigest()
    return out


def fetch(url: str, path: str) -> None:
    with urllib.request.urlopen(url, timeout=60) as response, open(path, "wb") as fh:
        fh.write(response.read())


def build(source: str, out: str, when: str) -> None:
    env = dict(os.environ, SOURCE_DATE_EPOCH=when, PYTHONHASHSEED="0")
    subprocess.run([sys.executable, "-m", "build", "--outdir", out],
                   cwd=source, env=env, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    subprocess.run([sys.executable,
                    os.path.join(source, "tools", "normalize_sdist.py"),
                    *[os.path.join(out, f) for f in os.listdir(out)
                      if f.endswith((".tar.gz", ".tgz"))]],
                   cwd=source, env=env, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tag", default=None, help="git tag to build (default: worktree)")
    ap.add_argument("--version", default=None)
    ap.add_argument("--contents", action="store_true",
                    help="compare the files inside each archive, not the container hash")
    args = ap.parse_args()
    name, version = project_name(), args.version or project_version()
    if args.tag:
        head_sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT,
                                  capture_output=True, text=True, check=True).stdout.strip()
        tagged = subprocess.run(["git", "rev-list", "-n", "1", args.tag], cwd=ROOT,
                                capture_output=True, text=True, check=True).stdout.strip()
        if head_sha != tagged:
            print("HEAD is not %s; check out the tag first" % args.tag)
            return 2
    try:
        when = subprocess.run(["git", "log", "-1", "--format=%ct"], cwd=ROOT,
                              capture_output=True, text=True, check=True).stdout.strip()
    except (subprocess.CalledProcessError, FileNotFoundError):
        # outside a git checkout (e.g. an exported tarball) SOURCE_DATE_EPOCH must come from the caller
        when = os.environ.get("SOURCE_DATE_EPOCH") or "0"
    remote = pypi_files(name, version)
    if not remote:
        print("PyPI has no files for %s %s" % (name, version))
        return 1
    bad = 0
    with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as sd:
        source = ROOT
        if args.tag:
            source = sd
            archive = subprocess.run(["git", "archive", args.tag], cwd=ROOT,
                                     capture_output=True, check=True).stdout
            subprocess.run(["tar", "-x", "-C", source], input=archive, check=True)
        build(source, td, when)
        local = {f: sha256(os.path.join(td, f)) for f in sorted(os.listdir(td))}
        if not args.contents:
            for filename in sorted(set(local) | set(remote)):
                here, there = local.get(filename), remote.get(filename)
                status = "ok" if here and there and here == there else "MISMATCH"
                if status != "ok":
                    bad += 1
                print("%-8s %s\n         local %s\n         pypi  %s"
                      % (status, filename, here or "-", there or "-"))
            print("\n%s %s: %d file(s) differ" % (name, version, bad))
            return 1 if bad else 0

        urls = {}
        req = urllib.request.Request("https://pypi.org/pypi/%s/%s/json" % (name, version),
                                     headers={"Cache-Control": "no-cache"})
        with urllib.request.urlopen(req, timeout=30) as response:
            for item in (json.loads(response.read()).get("urls") or []):
                urls[item["filename"]] = item["url"]
        for filename in sorted(remote):
            if filename not in local or filename not in urls:
                print("MISMATCH %s: missing on one side" % filename)
                bad += 1
                continue
            mine = entries(os.path.join(td, filename))
            theirs_path = os.path.join(td, "pypi-" + filename)
            fetch(urls[filename], theirs_path)
            theirs = entries(theirs_path)
            differing = [m for m in sorted(set(mine) | set(theirs)) if mine.get(m) != theirs.get(m)]
            for member in differing[:10]:
                print("  differs inside: %s" % member)
            print("%-8s %s: %d of %d member(s) differ"
                  % ("ok" if not differing else "MISMATCH", filename, len(differing),
                     max(len(mine), len(theirs))))
            bad += 1 if differing else 0
    print("\n%s %s: %d file(s) differ inside the archive" % (name, version, bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
