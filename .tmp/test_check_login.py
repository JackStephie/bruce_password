# -*- coding: utf-8 -*-
"""临时验证 check_login.py 的输出。"""
import sys
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / ".tmp"))

import check_login  # noqa: E402
import user_lab  # noqa: E402


def run(port, *args):
    sys.argv = ["check_login.py", "--url", f"http://127.0.0.1:{port}/login", *args]
    try:
        check_login.main()
    except SystemExit as exc:
        print("exit:", exc.code)
    print("-" * 60)


def main() -> int:
    server = ThreadingHTTPServer(("127.0.0.1", 0), user_lab.Handler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()

    run(port, "--user", "admin", "--password", "admin123",
        "--success-json", "code=1", "--fail-json", "code=0")
    run(port, "--user", "admin", "--password", "wrong",
        "--success-json", "code=1", "--fail-json", "code=0")
    run(port, "--user", "admin", "--password", "admin123", "--json",
        "--success-json", "code=1", "--fail-json", "code=0")

    server.shutdown()
    server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
