"""Inventory redistributed runtimes and dependencies and copy their upstream notices."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from importlib import metadata
from pathlib import Path, PurePosixPath

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name


_INDEX = "THIRD-PARTY-NOTICES.txt"
_TERMS = "third-party-licenses"
_NOTICE_NAME = re.compile(
    r"^(?:software[-_. ]+)?(?:licen[cs]e|copying|copyright|notice|authors|third[-_. ]+party)"
    r"(?:s|[-_. ].*|$)",
    re.I,
)
_VERSION = re.compile(r"v?[0-9][A-Za-z0-9.!+_-]{0,79}")
_COMPONENT = re.compile(r"[@A-Za-z0-9][A-Za-z0-9._+@-]{0,179}")


@dataclass
class Component:
    name: str
    version: str
    license: str = ""
    # Each source is paired with its location relative to the distribution metadata.
    notices: list[tuple[Path, PurePosixPath]] = field(default_factory=list)


def _relative(value: str) -> PurePosixPath | None:
    path = PurePosixPath(value)
    if not path.parts or any(not _COMPONENT.fullmatch(part) for part in path.parts):
        return None
    return path


def _license_file(path: PurePosixPath | Path) -> bool:
    # Source modules such as license_plate_recognizer.py are not license texts.
    return path.suffix.lower() not in {".py", ".pyc", ".pyi", ".js", ".mjs", ".cjs"} and (
        bool(_NOTICE_NAME.fullmatch(path.name))
        or bool(re.search(r"[-_]licen[cs]e\.(?:txt|md|rst)$", path.name, re.I))
    )


def _terms(source: Path, relative: PurePosixPath, root: Path) -> tuple[Path, PurePosixPath] | None:
    if not source.is_file() or not source.resolve().is_relative_to(root.resolve()):
        return None
    return source, relative


def _root_terms(root: Path) -> list[tuple[Path, PurePosixPath]]:
    return [
        item for path in sorted(root.iterdir())
        if _license_file(path) and (relative := _relative(path.name))
        and (item := _terms(path, relative, root))
    ] if root.is_dir() else []


def _label(value: object) -> str:
    """Keep short license identifiers and keep unstructured metadata out of the inventory."""
    if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9 .,+()_/-]{1,120}", value.strip()):
        return value.strip()
    return ""


def _runtime_license(out: Path, executable: Path, variable: str) -> Path:
    override = os.environ.get(variable)
    if override:
        selected = Path(override)
        if not selected.is_file():
            raise FileNotFoundError(f"{variable} must point to the runtime's upstream license file")
        return selected
    for folder in (executable.parent, out):
        for name in ("LICENSE", "LICENSE.txt", "COPYING", "COPYING.txt"):
            proposed = folder / name
            if proposed.is_file():
                return proposed
    raise FileNotFoundError(f"Runtime license missing. Set {variable} to the upstream license file.")


def _runtime_components(bundle: Path) -> list[Component]:
    python_home = Path(sys.base_prefix)
    python_exe = python_home / "python.exe"
    python_license = _runtime_license(bundle / "_internal", python_exe, "PYTHON_LICENSE_FILE")
    node = bundle / "kordoc" / "node.exe"
    if not node.is_file():
        raise FileNotFoundError("Bundled kordoc/node.exe is missing")
    node_source = shutil.which("node")
    node_license = _runtime_license(
        node.parent, Path(node_source) if node_source else node, "NODE_LICENSE_FILE"
    )
    result = subprocess.run([node, "--version"], check=True, capture_output=True, timeout=15)
    node_version = result.stdout.decode("ascii").strip()
    if not _VERSION.fullmatch(node_version):
        raise ValueError("Could not read the version of bundled Node.js")
    components = [
        Component("CPython", ".".join(map(str, sys.version_info[:3])), notices=[
            (python_license, PurePosixPath("LICENSE.txt")),
        ]),
        Component("Node.js", node_version, notices=[
            (node_license, PurePosixPath("LICENSE.txt")),
        ]),
    ]
    # PyInstaller copies Tcl/Tk's script library into these directories on Windows.
    for name, folder in (("Tcl", "_tcl_data"), ("Tk", "_tk_data")):
        packaged = bundle / "_internal" / folder
        if packaged.is_dir():
            candidates = [packaged]
            prefix = python_home / "tcl"
            if prefix.is_dir():
                candidates.extend(sorted(path for path in prefix.glob(name.lower() + "[0-9]*") if path.is_dir()))
            titles = {}
            for candidate in candidates:
                for source, relative in _root_terms(candidate):
                    titles.setdefault(relative, source)
            components.append(Component(name, "", notices=[(source, path) for path, source in titles.items()]))
    return components


def _python_component(dist: metadata.Distribution) -> Component:
    info = dist.metadata
    name, version = info["Name"], dist.version
    declared = _label(info.get("License-Expression")) or _label(info.get("License"))
    if not declared:
        declared = " / ".join(filter(None, (
            _label(classifier.rsplit(" :: ", 1)[-1])
            for classifier in info.get_all("Classifier") or ()
            if classifier.startswith("License :: ")
        )))
    root = Path(dist.locate_file(""))
    relative_paths = []
    for item in dist.files or ():
        relative = _relative(item.as_posix())
        if not relative:
            continue
        if _license_file(relative) or any(
            parent.endswith(".dist-info") and child == "licenses"
            for parent, child in zip(relative.parts, relative.parts[1:])
        ):
            relative_paths.append(relative)
    notices = [
        item for relative in sorted(set(relative_paths))
        if (item := _terms(Path(dist.locate_file(str(relative))), relative, root))
    ]
    return Component(name, version, declared, notices)


def _python_components(bundle: Path) -> list[Component]:
    # Use the runtime dependency graph plus distributions whose metadata was
    # explicitly collected by PyInstaller. Avoid the unrelated build/test environment.
    root = metadata.distribution("pii-guard")
    bundled_metadata = list(metadata.distributions(path=[str(bundle / "_internal")]))
    roots = [*map(Requirement, root.requires or ()), Requirement("pyinstaller")]
    roots.extend(Requirement(d.metadata["Name"]) for d in bundled_metadata if d.metadata["Name"])
    pending = [(requirement, False) for requirement in roots]
    seen = {}
    extras_by_name: dict[str, set[str]] = {"pii-guard": set()}
    while pending:
        requirement, include_optional = pending.pop()
        if requirement.marker and not include_optional and not requirement.marker.evaluate({"extra": ""}):
            continue
        name = canonicalize_name(requirement.name)
        if name == "pii-guard":
            continue
        current_extras = {"", *requirement.extras}
        previous = extras_by_name.get(name, set())
        if not (current_extras - previous):
            continue
        dist = metadata.distribution(requirement.name)
        extras_by_name[name] = previous | current_extras
        seen[name] = _python_component(dist)
        if name == "pyinstaller":
            continue  # The bootloader is shipped. Its build toolchain is not.
        for child_spec in dist.requires or ():
            child = Requirement(child_spec)
            if child.marker is None or any(child.marker.evaluate({"extra": extra}) for extra in current_extras):
                pending.append((child, True))
    return sorted(seen.values(), key=lambda c: c.name.lower())


def _npm_components(bundle: Path) -> list[Component]:
    root = bundle / "kordoc"
    lock = json.loads((root / "package-lock.json").read_text(encoding="utf-8"))
    found = []
    for key, entry in sorted(lock["packages"].items()):
        relative = _relative(key)
        if not relative or relative.parts[0] != "node_modules":
            continue
        folder = (root / relative).resolve()
        if not folder.is_relative_to(root.resolve()):
            raise ValueError("An installed npm package is outside the bundle")
        manifest = folder / "package.json"
        if not manifest.is_file():
            continue  # npm ci excludes some platforms and dependency groups.
        if not manifest.resolve().is_relative_to(folder):
            raise ValueError("An installed npm package manifest is outside its directory")
        package = json.loads(manifest.read_text(encoding="utf-8"))
        name, version = package["name"], package["version"]
        if not isinstance(name, str) or not _relative(name) or not _VERSION.fullmatch(version):
            raise ValueError("Invalid installed npm package metadata")
        if entry.get("version") != version:
            raise ValueError(f"Installed npm version differs from package-lock.json for {name}")
        license = _label(package.get("license")) or _label(entry.get("license"))
        found.append((relative, Component(name, version, license, _root_terms(folder))))
    return found


def _append_section(
    lines: list[str], heading: str, bundle: Path, components: list[tuple[PurePosixPath, Component]]
) -> None:
    lines.extend(("", heading, "=" * len(heading)))
    for location, component in components:
        title = " ".join(filter(None, (component.name, component.version)))
        lines.append(title + (f" ({component.license})" if component.license else ""))
        for source, relative in component.notices:
            path = PurePosixPath(_TERMS) / location / relative
            target = bundle / path
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
            lines.append(f"  {path.as_posix()}")
        if not component.notices:
            lines.append("  No separate license text was present in the inspected package files.")
        lines.append("")


def write_notices(bundle: Path) -> Path:
    """Write the release notice index and include available upstream license texts."""
    bundle = Path(bundle)
    runtimes = _runtime_components(bundle)
    python = _python_components(bundle)
    npm = _npm_components(bundle)

    lines = [
        "PII Guard for Windows — Third-party notices",
        "",
        "PII Guard's own license is in LICENSE.txt.",
        "This index lists runtime packages, the PyInstaller bootloader, and software",
        "identified from package metadata. Declared dependency packages may be",
        "included in part by the Python packager. License labels come from upstream",
        "metadata. The referenced files retain the upstream wording.",
    ]
    _append_section(lines, "Runtimes", bundle, [
        (PurePosixPath("runtimes", c.name), c) for c in runtimes
    ])
    _append_section(lines, "Python distributions", bundle, [
        (PurePosixPath("python", canonicalize_name(c.name)), c) for c in python
    ])
    _append_section(lines, "Installed npm packages", bundle, [
        (PurePosixPath("npm") / location, c) for location, c in npm
    ])
    lines.extend((
        "Windows OCR uses the operating system when available.",
        "Korean OCR data: https://github.com/tesseract-ocr (Apache-2.0).",
        "Apache-2.0 text: kordoc/node_modules/tesseract.js/LICENSE.md.",
        "",
    ))
    result = bundle / _INDEX
    result.write_text("\n".join(lines), encoding="utf-8")
    return result
