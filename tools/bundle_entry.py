"""배포 묶음(pii-guard.exe)의 시작점. tools/build_bundle.py 가 쓴다."""

import sys

from pii_guard.cli import main

if __name__ == "__main__":
    sys.exit(main())
