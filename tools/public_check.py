"""Check staged files, outgoing commits and public Windows build inputs.

The optional extra terms file belongs in local Git metadata only. Failures never
echo the matched content, filenames supplied by the user, or commit messages.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tomllib
import unicodedata


class Refused(ValueError):
    pass


MANIFEST = "tools/public-files.txt"
SETTINGS = "tools/installer/설정.json"
MAX_SIZE = 2 * 1024 * 1024
HOST = "pii_guard.native"
# Only the reviewed, empty template may ship. Normalize Windows checkout EOL.
TEMPLATE = "f771ca86d83519b21386609b794569e55214cd26edab404613627950dc384ee0"
PUBLIC_IMAGES = {
    "extension/icons/icon128.png": "d0283a5ed66ed8d737ece258efbb23cea0016b69a18a437accec4fbeea8de9ce",
    "extension/icons/icon16.png": "cc711cac667443d4e596d6a805cdecb78d4719950b515f3ab7c0fd80c4c92d83",
    "extension/icons/icon32.png": "f31e98970a95610488473b0dbb1bf55cf6d298cfa86efbfabe2c2eef6841770b",
    "extension/icons/icon48.png": "cd78792bb6005e2f5abfd5be168e3573b255c1ceae27fbff9d851c8268472ec2",
}
PRIVATE = re.compile(
    r"(?i)(?<![\w.])(?:[a-z0-9-]+\.)+(?:corp|internal|intranet)(?![\w.])"
    r"|(?<![\w.])(?:10\.\d+|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}(?!\d)"
    r"|-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"
    r"|(?i:/[U]sers/|[A-Z]:[\\/]Users[\\/])[^/\\\s<>%$]+[\\/]"
)


def normalize(text):
    return "".join(c for c in unicodedata.normalize("NFKC", text).casefold()
                   if not c.isspace() and unicodedata.category(c) != "Cf")


def scan(text, terms):
    clean = normalize(text) if terms else ""
    if PRIVATE.search(text) or any(term in clean for term in terms):
        raise Refused("non-public indicator")


def validate(files: dict[str, bytes], terms=()):
    allowed = files[MANIFEST].decode("utf-8").splitlines()
    if set(allowed) != files.keys() or len(allowed) != len(files):
        raise Refused("file inventory changed")
    for path, data in files.items():
        scan(path, terms)
        if path in PUBLIC_IMAGES:
            if hashlib.sha256(data).hexdigest() != PUBLIC_IMAGES[path]:
                raise Refused("image changed")
            continue
        if b"\0" in data or len(data) > MAX_SIZE:
            raise Refused("unreviewed binary or large file")
        scan(data.decode("utf-8-sig"), terms)
    if hashlib.sha256(files[SETTINGS].replace(b"\r\n", b"\n")).hexdigest() != TEMPLATE:
        raise Refused("installer defaults changed")
    manifest = json.loads(files["extension/manifest.json"])
    version = tomllib.loads(files["pyproject.toml"].decode("utf-8"))["project"]["version"]
    if manifest["name"] != "PII Guard" or manifest["version"] != version:
        raise Refused("extension identity")
    sites = {"https://chatgpt.com/*", "https://claude.ai/*", "https://gemini.google.com/*",
             "http://127.0.0.1:8765/*"}
    if (set(manifest["permissions"]) != {"nativeMessaging", "storage"}
            or set(manifest["host_permissions"]) != sites
            or any(set(script["matches"]) != sites for script in manifest["content_scripts"])
            or any(k in manifest for k in ("optional_host_permissions", "optional_permissions", "externally_connectable"))):
        raise Refused("unexpected extension access")
    for path, decl in (("extension/background.js", "const HOST"), ("src/pii_guard/native.py", "HOST_NAME")):
        if not re.search(rf'^{decl} = "{re.escape(HOST)}";?\r?$', files[path].decode("utf-8"), re.M):
            raise Refused("native host identity")


def git(*args, data=None):
    return subprocess.run(["git", *args], input=data, capture_output=True, check=True).stdout


def snapshot(tree):
    rows = git("ls-tree", "-r", "-z", tree).split(b"\0")
    paths, ids = [], []
    for row in filter(None, rows):
        meta, name = row.split(b"\t", 1)
        mode, kind, oid = meta.split()
        if kind != b"blob" or mode not in (b"100644", b"100755"):
            raise Refused("links and submodules are not distribution inputs")
        paths.append(name.decode("utf-8"))
        ids.append(oid)
    request = b"\n".join(ids) + b"\n"
    sizes = git("cat-file", "--batch-check=%(objectsize)", data=request).splitlines()
    if len(sizes) != len(paths) or any(int(size) > MAX_SIZE for size in sizes):
        raise Refused("unexpected file size")
    data = git("cat-file", "--batch", data=request)
    files = {}
    offset = 0
    for path, size in zip(paths, sizes):
        start = data.index(b"\n", offset) + 1
        files[path] = data[start:start + int(size)]
        offset = start + int(size) + 1
    return files


def outgoing(lines, terms):
    seen = set()
    for line in lines:
        _, new, remote, old = line.split()
        if not new.strip("0"):  # deletion
            continue
        scan(remote, terms)
        obj = git("cat-file", "-t", new).strip()
        if obj == b"tag":
            scan(git("cat-file", "tag", new).decode("utf-8"), terms)
        head = git("rev-parse", "--verify", new + "^{commit}").strip().decode()
        exclude = ["^" + old] if old.strip("0") else ["--not", "--remotes=origin"]
        for commit in [head, *git("rev-list", head, *exclude).decode().splitlines()]:
            if commit not in seen:
                scan(git("log", "-1", "--format=%an %ae %cn %ce %B", commit).decode(), terms)
                validate(snapshot(commit), terms)
                seen.add(commit)


def check_inputs(root: Path, files):
    # The packager walks these directories. Include untracked files in this check.
    for prefix in ("extension", "tools/installer", "src/pii_guard"):
        base = root / prefix
        for path in base.rglob("*"):
            rel = path.relative_to(root)
            if path.is_symlink() or path.is_junction():
                raise Refused("linked build input")
            if path.is_dir() or ("__pycache__" in rel.parts and path.suffix == ".pyc"):
                continue
            name = rel.as_posix()
            if name not in files or path.read_bytes().replace(b"\r\n", b"\n") != files[name].replace(b"\r\n", b"\n"):
                raise Refused("unreviewed build input")


def check_bundle(folder: Path, files):
    """Inspect the actual packaged application, including its embedded module names."""
    from PyInstaller.archive.readers import CArchiveReader

    if {p.name for p in folder.iterdir()} != {
        "pii-guard.exe", "_internal", "kordoc", "extension", "README.md", "LICENSE.txt",
        "THIRD-PARTY-NOTICES.txt", "third-party-licenses",
        *(Path(p).name for p in files if p.startswith("tools/installer/")),
    }:
        raise Refused("unexpected distribution contents")
    copies = {"README.md": "README.md", "LICENSE.txt": "LICENSE", "설정.json": SETTINGS}
    copies.update({f"kordoc/{name}": f"tools/kordoc/{name}" for name in
                   ("package.json", "package-lock.json", "hwp_copy.cjs", "ocr_local.cjs")})
    for dest, source in copies.items():
        if (folder / dest).read_bytes().replace(b"\r\n", b"\n") != files[source].replace(b"\r\n", b"\n"):
            raise Refused("packaged input changed")
    paths = {p.relative_to(folder).as_posix() for p in (folder / "extension").rglob("*") if p.is_file()}
    if paths != {name for name in files if name.startswith("extension/") and not name.startswith("extension/test/")}:
        raise Refused("unexpected browser files")
    for name in paths:
        data = (folder / name).read_bytes()
        if name == "extension/manifest.json":
            expected_manifest = json.loads(files[name])
            test = "http://127.0.0.1:8765/*"
            expected_manifest["host_permissions"].remove(test)
            for script in expected_manifest["content_scripts"]:
                script["matches"].remove(test)
            if json.loads(data) != expected_manifest:
                raise Refused("packaged extension identity")
        elif data.replace(b"\r\n", b"\n") != files[name].replace(b"\r\n", b"\n"):
            raise Refused("packaged extension changed")
    expected = {name[:-3].replace("/", ".").removeprefix("src.").removesuffix(".__init__")
                for name in files if name.startswith("src/pii_guard/") and name.endswith(".py")}
    archive = CArchiveReader(str(folder / "pii-guard.exe"))
    [embedded] = [name for name in archive.toc if name.endswith(".pyz")]
    modules = archive.open_embedded_archive(embedded).toc
    if expected != {name for name in modules if name == "pii_guard" or name.startswith("pii_guard.")}:
        raise Refused("packaged module list changed")


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--staged", action="store_true")
    mode.add_argument("--pre-push", action="store_true")
    parser.add_argument("--terms", type=Path)
    parser.add_argument("--bundle", type=Path)
    args = parser.parse_args()
    try:
        terms = ()
        if args.terms:
            terms = tuple(normalize(line) for line in args.terms.read_text(encoding="utf-8").splitlines() if line.strip())
            if not terms:
                raise Refused("missing local terms")
        if args.pre_push:
            outgoing(sys.stdin, terms)
        else:
            files = snapshot(git("write-tree").decode().strip() if args.staged else "HEAD")
            validate(files, terms)
            if not args.staged:
                check_inputs(Path.cwd(), files)
                if args.bundle:
                    check_bundle(args.bundle, files)
    except (ValueError, KeyError, TypeError, OSError, subprocess.CalledProcessError) as exc:
        print("Public check refused:", str(exc) if isinstance(exc, Refused) else "invalid input", file=sys.stderr)
        return 1
    print("Public distribution checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
