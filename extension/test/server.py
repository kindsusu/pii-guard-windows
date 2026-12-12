"""확장 프로그램 시험용 가짜 서버. 시험 페이지를 내주고, 받은 요청 본문을 그대로 기록한다.

    python extension/test/server.py 기록파일.txt   (http://127.0.0.1:8765)

기록 파일에 원래 값(가짜 개인정보)이 남아 있으면 확장 프로그램이 새어 나가게 둔 것이다.
"""

from __future__ import annotations

import sys
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).parent
LOG = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "received.log"


class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(ROOT), **kwargs)

    def do_POST(self):  # noqa: N802
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        with LOG.open("ab") as f:
            f.write(f"--- {self.path}\n".encode() + body + b"\n")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"ok":true}')

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    LOG.write_bytes(b"")
    ThreadingHTTPServer(("127.0.0.1", 8765), Handler).serve_forever()
