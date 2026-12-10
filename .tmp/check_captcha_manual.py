# -*- coding: utf-8 -*-
"""临时验证：--captcha-manual 的交互式输入路径（用管道喂两次答案）。"""
import subprocess
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import demo_server  # noqa: E402


def main() -> int:
    server = demo_server.DemoServer(
        ("127.0.0.1", 0), demo_server.Handler, captcha_code="4821"
    )
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{port}"

    work = ROOT / ".tmp"
    users = work / "manual_users.txt"
    users.write_text("admin\n", encoding="utf-8")
    passwords = work / "manual_passwords.txt"
    passwords.write_text("admin123\nwrongpass\n", encoding="utf-8")
    out = work / "manual_found.txt"

    cmd = [
        sys.executable,
        str(ROOT / "bruteforce.py"),
        "--url", f"{base}/captcha/login",
        "--users", str(users), "--passwords", str(passwords),
        "--captcha-url", f"{base}/captcha/image",
        "--captcha-field", "captcha",
        "--captcha-manual",
        "--fail-text", "用户名或密码错误",
        "--all", "--out", str(out),
    ]
    result = subprocess.run(
        cmd, cwd=ROOT, input="4821\n4821\n", text=True,
        capture_output=True, timeout=120, encoding="utf-8", errors="replace",
    )
    hits = [line for line in out.read_text(encoding="utf-8").splitlines() if line.strip()]
    print("exit:", result.returncode)
    print("stdout tail:", "\n".join(result.stdout.splitlines()[-4:]))
    print("hits:", hits)
    server.shutdown()
    server.server_close()
    return 0 if result.returncode == 0 and hits == ["admin:admin123"] else 1


if __name__ == "__main__":
    sys.exit(main())
