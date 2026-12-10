# -*- coding: utf-8 -*-
"""复现“自建靶场 code=0 失败 / code=1 成功，为什么没命中”。"""
import subprocess
import sys
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / ".tmp"))

import user_lab  # noqa: E402


def main() -> int:
    server = ThreadingHTTPServer(("127.0.0.1", 0), user_lab.Handler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{port}"

    work = ROOT / ".tmp"
    users = work / "ul_users.txt"
    users.write_text("admin\n", encoding="utf-8")
    passwords = work / "ul_passwords.txt"
    passwords.write_text("admin123\nwrongpass\n", encoding="utf-8")
    out = work / "ul_found.txt"

    def run(name, extra):
        if out.exists():
            out.unlink()
        cmd = [
            sys.executable,
            str(ROOT / "bruteforce.py"),
            "--url", f"{base}/login",
            "--users", str(users), "--passwords", str(passwords),
            "--success-json", "code=1",
            "--fail-json", "code=0",
            *extra,
            "--all", "--out", str(out),
        ]
        result = subprocess.run(
            cmd, cwd=ROOT, capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=120,
        )
        hits = [
            line for line in out.read_text(encoding="utf-8").splitlines() if line.strip()
        ] if out.exists() else []
        print(f"[{name}] exit={result.returncode} hits={hits}")
        print("  stdout tail:", " | ".join(result.stdout.splitlines()[-3:]))
        if result.returncode != 0:
            print("  stderr tail:", " | ".join(result.stderr.splitlines()[-2:]))

    print("靶场:", base)
    run("A. 还填着内置靶场的复验地址", ["--verify-url", "http://127.0.0.1:8900/api/me"])
    run("B. 清空复验地址", [])
    run("C. 复验地址改用自己的 /api/me", ["--verify-url", f"{base}/api/me"])

    server.shutdown()
    server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
