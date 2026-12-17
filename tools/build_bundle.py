"""시범·배포 PC용 묶음 폴더를 만든다. Python·Node.js·Git을 설치하지 않은 PC에서 그대로 쓰는 폴더.

    .venv\\Scripts\\python.exe tools\\build_bundle.py

만드는 것: dist\\pii-guard\\
    pii-guard.exe          ← 명령줄 도구 (Python 포함)
    _internal\\             ← 실행에 필요한 파일
    kordoc\\node.exe        ← 한글·워드·PDF 읽기용 Node.js (설치 불필요)
    kordoc\\node_modules\\  ← kordoc (package-lock.json 고정 버전, 개발·선택 구성 요소 제외)
    extension\\             ← claude.ai 보호 브라우저 확장 프로그램
    설치.cmd·제거.cmd       ← 더블클릭 설치·제거 (관리자 권한 요청)
    점검.cmd               ← 설치가 제대로 동작하는지 자가 진단
    설정.json              ← 설치 전에 관리자가 명부 위치·스토어 확장 프로그램 ID를 적는 곳

이 PC에 필요한 것: 개발 환경(.venv, pyinstaller), Node.js·npm(묶음을 만들 때만)
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
BUILD = ROOT / "build"
OUT = DIST / "pii-guard"


def run(cmd: list[str], **kwargs) -> None:
    print("  >", " ".join(cmd))
    subprocess.run(cmd, check=True, **kwargs)


def build_exe() -> None:
    print("1. pii-guard.exe 만들기 (PyInstaller)")
    run([
        sys.executable, "-m", "PyInstaller",
        "--noconfirm", "--clean", "--console",
        "--name", "pii-guard",
        "--distpath", str(DIST),
        "--workpath", str(BUILD / "pyinstaller"),
        "--specpath", str(BUILD),
        "--paths", str(ROOT / "src"),
        "--collect-submodules", "pii_guard",
        "--collect-all", "presidio_analyzer",
        "--collect-all", "spacy",
        "--collect-all", "pypdfium2",
        "--collect-all", "pypdfium2_raw",
        "--collect-data", "reportlab",
        "--copy-metadata", "pii-guard",
        # 쓰지 않는 큰 묶음은 뺀다
        "--hidden-import", "pystray._win32",
        "--hidden-import", "PIL._tkinter_finder",
        "--exclude-module", "matplotlib",
        "--exclude-module", "IPython",
        "--exclude-module", "pytest",
        str(ROOT / "tools" / "bundle_entry.py"),
    ])


def build_kordoc() -> None:
    print("2. kordoc과 node.exe 넣기")
    target = OUT / "kordoc"
    target.mkdir(parents=True, exist_ok=True)
    for name in ("package.json", "package-lock.json", "ocr_local.cjs", "hwp_copy.cjs"):
        shutil.copy2(ROOT / "tools" / "kordoc" / name, target / name)
    npm = shutil.which("npm")
    node = shutil.which("node")
    if not npm or not node:
        sys.exit("Node.js(npm)가 없어 kordoc을 넣지 못함. 묶음을 만드는 PC에 Node.js 20 이상을 설치하십시오.")
    # 잠금 파일 그대로 설치. 시험용 한글 생성 도구(개발용)와 선택 구성 요소(OCR 등)는 넣지 않는다
    run([npm, "ci", "--omit=dev", "--omit=optional", "--no-audit", "--no-fund"], cwd=target)
    shutil.copy2(node, target / "node.exe")


def copy_extension() -> None:
    print("3. 브라우저 확장 프로그램 넣기")
    # 시험 페이지·가짜 서버(test)는 넣지 않는다
    shutil.copytree(ROOT / "extension", OUT / "extension", ignore=shutil.ignore_patterns("test", "*.log"))
    # 시험 페이지 주소(127.0.0.1:8765) 권한도 뺀다. key는 남긴다(직접 불러올 때 확장 ID가 고정되어야 PC 프로그램과 연결됨)
    manifest_path = OUT / "extension" / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    test_host = "http://127.0.0.1:8765/*"
    manifest["host_permissions"] = [h for h in manifest.get("host_permissions", []) if h != test_host]
    for script in manifest.get("content_scripts", []):
        script["matches"] = [h for h in script["matches"] if h != test_host]
    for res in manifest.get("web_accessible_resources", []):
        res["matches"] = [h for h in res.get("matches", []) if h != test_host]
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")


def copy_installer() -> None:
    print("4. 설치.cmd·제거.cmd·설정.json 넣기")
    for item in (ROOT / "tools" / "installer").iterdir():
        shutil.copy2(item, OUT / item.name)


def main() -> None:
    if OUT.exists():
        shutil.rmtree(OUT)
    build_exe()
    build_kordoc()
    copy_extension()
    copy_installer()
    shutil.copy2(ROOT / "LICENSE", OUT / "LICENSE.txt")
    shutil.copy2(ROOT / "README.md", OUT / "README.md")
    from bundle_notices import write_notices
    write_notices(OUT)
    size = sum(f.stat().st_size for f in OUT.rglob("*") if f.is_file())
    print(f"완료: {OUT}  ({size / 1024 / 1024:.0f}MB)")


if __name__ == "__main__":
    main()
