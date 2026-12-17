"""스토어 제출용 확장 프로그램 묶음을 만든다.

    python tools/store_package.py   → dist/store/pii-guard-extension-<버전>.zip

개발용 extension/ 과 다른 점
- manifest의 key를 뺀다 (스토어가 ID를 새로 정해 준다. 첫 업로드에 key가 있으면 거부된다는 보고가 있음)
- 시험 페이지 주소(127.0.0.1:8765)를 뺀다
- 이름에서 '(시제품)'을 뺀다
- test 폴더, 아이콘 원본(svg)은 넣지 않는다
Chrome 웹 스토어와 Edge 추가 기능에 같은 zip을 올린다.
"""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "extension"
OUT = ROOT / "dist" / "store"
TEST_HOST = "http://127.0.0.1:8765/*"


def store_manifest() -> dict:
    m = json.loads((SRC / "manifest.json").read_text(encoding="utf-8"))
    m.pop("key", None)
    # 동봉판만 자체 재로드 횟수를 기록한다.
    m["permissions"] = [perm for perm in m["permissions"] if perm != "storage"]
    m["name"] = m["name"].replace(" (시제품)", "")
    m["host_permissions"] = [h for h in m["host_permissions"] if h != TEST_HOST]
    for script in m["content_scripts"]:
        script["matches"] = [h for h in script["matches"] if h != TEST_HOST]
    return m


def build() -> Path:
    manifest = store_manifest()
    OUT.mkdir(parents=True, exist_ok=True)
    out = OUT / f"pii-guard-extension-{manifest['version']}.zip"
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("manifest.json", json.dumps(manifest, ensure_ascii=False, indent=2))
        for rel in ("background.js", "content.js", "page.js", "session.js", "session-isolated.js",
                    *manifest["icons"].values()):
            z.write(SRC / rel, rel)
    return out


if __name__ == "__main__":
    print(f"완료: {build()}")
