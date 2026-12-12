import json
from email.message import Message
from pathlib import Path, PurePosixPath
from types import SimpleNamespace

import pytest

from tools import bundle_notices


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def manifest(path, data):
    return write(path, json.dumps(data).encode("utf-8"))


class Distribution:
    def __init__(self, folder, name, *, requires=(), files=(), headers=None):
        self.folder = folder
        self.requires = requires
        self.files = [PurePosixPath(file) for file in files]
        self.version = "1.2.0"
        self.metadata = Message()
        self.metadata["Name"] = name
        for key, value in (headers or {}).items():
            self.metadata[key] = value

    def locate_file(self, item):
        return self.folder / item


def test_build_notices_copies_runtime_and_dependency_terms(tmp_path, monkeypatch):
    bundle = tmp_path / "install"
    installed_node = write(bundle / "kordoc" / "node.exe", b"bundled node")
    official_node = write(tmp_path / "official node" / "node.exe", b"same binary")
    write(official_node.with_name("LICENSE"), b"Node license")
    python = tmp_path / "official python"
    write(python / "LICENSE.txt", b"Python license")
    write(bundle / "_internal" / "_tcl_data" / "license.terms", b"Tcl license")
    monkeypatch.setattr(bundle_notices.sys, "base_prefix", str(python))
    monkeypatch.delenv("PYTHON_LICENSE_FILE", raising=False)
    monkeypatch.delenv("NODE_LICENSE_FILE", raising=False)
    monkeypatch.setattr(bundle_notices.shutil, "which", lambda _: str(official_node))

    def version(args, **kwargs):
        assert args == [installed_node, "--version"]
        assert kwargs["check"]
        return SimpleNamespace(stdout=b"v22.23.5\r\n")

    monkeypatch.setattr(bundle_notices.subprocess, "run", version)
    lib = tmp_path / "site-packages"
    write(lib / "first-1.2.0.dist-info" / "licenses" / "LICENSE", b"Wheel copyright\r\n")
    write(lib / "second" / "LICENCE.rst", b"Second upstream license")
    write(lib / "second" / "license_plate.py", b"should not be copied")
    write(lib / "PyInstaller" / "COPYING.txt", b"PyInstaller terms")
    packages = {
        "pii-guard": Distribution(lib, "pii-guard", requires=[
            "first[support]", "dev-only; extra == 'dev'", "other-os; sys_platform == 'nonexistent'",
        ]),
        "first": Distribution(lib, "First", requires=["second; extra == 'support'"], files=[
            "first-1.2.0.dist-info/licenses/LICENSE",
        ], headers={"License-Expression": "MIT", "Author-email": "not-for-output@example.test"}),
        "second": Distribution(lib, "Second", files=["second/LICENCE.rst", "second/license_plate.py"],
                               headers={"Classifier": "License :: OSI Approved :: MIT License"}),
        "pyinstaller": Distribution(lib, "PyInstaller", requires=["build-only"], files=["PyInstaller/COPYING.txt"]),
        "also-collected": Distribution(lib, "also-collected", headers={"License": "BSD-3-Clause"}),
    }
    monkeypatch.setattr(bundle_notices.metadata, "distribution", packages.__getitem__)
    monkeypatch.setattr(bundle_notices.metadata, "distributions",
                        lambda *, path: [packages["also-collected"]])

    kordoc = bundle / "kordoc"
    manifest(kordoc / "package-lock.json", {"packages": {
        "": {"name": "kordoc-dev"},
        "node_modules/@synthetic/ocr": {"version": "2.0.0", "license": "ISC"},
        "node_modules/unused-optional": {"version": "3.0.0", "optional": True},
        "node_modules/@synthetic/ocr/node_modules/ocr-helper": {"version": "1.0.1", "license": "MIT"},
    }})
    ocr = kordoc / "node_modules" / "@synthetic" / "ocr"
    manifest(ocr / "package.json", {"name": "@synthetic/ocr", "version": "2.0.0", "license": "Apache-2.0"})
    write(ocr / "LICENSE.txt", b"OCR package terms")
    manifest(ocr / "node_modules" / "ocr-helper" / "package.json", {"name": "ocr-helper", "version": "1.0.1"})

    report = bundle_notices.write_notices(bundle)
    index = report.read_text(encoding="utf-8")
    files = {
        "runtimes/CPython/LICENSE.txt": b"Python license",
        "runtimes/Node.js/LICENSE.txt": b"Node license",
        "runtimes/Tcl/license.terms": b"Tcl license",
        "python/first/first-1.2.0.dist-info/licenses/LICENSE": b"Wheel copyright\r\n",
        "python/second/second/LICENCE.rst": b"Second upstream license",
        "python/pyinstaller/PyInstaller/COPYING.txt": b"PyInstaller terms",
        "npm/node_modules/@synthetic/ocr/LICENSE.txt": b"OCR package terms",
    }
    terms = bundle / "third-party-licenses"
    assert {p.relative_to(terms).as_posix() for p in terms.rglob("*") if p.is_file()} == set(files)
    for relative, original in files.items():
        assert (terms / relative).read_bytes() == original
        assert f"third-party-licenses/{relative}" in index
    assert "Node.js v22.23.5" in index
    assert "also-collected 1.2.0 (BSD-3-Clause)" in index
    assert "ocr-helper 1.0.1 (MIT)" in index
    assert "@synthetic/ocr 2.0.0 (Apache-2.0)" in index
    assert "No separate license text" in index
    for unrelated in (str(tmp_path), "not-for-output", "dev-only", "other-os", "build-only", "unused-optional"):
        assert unrelated not in index


def test_npm_manifest_must_match_lock(tmp_path):
    lock = tmp_path / "kordoc" / "package-lock.json"
    manifest(lock, {"packages": {"node_modules/pkg": {"version": "1.2.0"}}})
    manifest(lock.parent / "node_modules" / "pkg" / "package.json", {"name": "pkg", "version": "3.0.0"})
    with pytest.raises(ValueError, match="version differs"):
        bundle_notices._npm_components(tmp_path)


def test_runtime_license_override_and_missing_notice(tmp_path, monkeypatch):
    root = tmp_path / "install"
    binary = root / "node.exe"
    monkeypatch.delenv("NODE_LICENSE_FILE", raising=False)
    with pytest.raises(FileNotFoundError, match="Set NODE_LICENSE_FILE"):
        bundle_notices._runtime_license(root, binary, "NODE_LICENSE_FILE")
    override = write(tmp_path / "official" / "LICENSE", b"License")
    monkeypatch.setenv("NODE_LICENSE_FILE", str(override))
    assert bundle_notices._runtime_license(root, binary, "NODE_LICENSE_FILE") == override
