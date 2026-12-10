#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
run_demo.py —— 一键跑完整演示：启动靶场 → 等就绪 → 跑暴力破解 → 关掉靶场。

适合在 VS Code 里直接点“运行”，或只开一个终端：
    python run_demo.py          # 命中第一组就停
    python run_demo.py --all    # 找出所有有效组合
    python run_demo.py --port 8901

它只用于本目录自带的 demo_server.py，不要拿它去打别人的站点。
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent


def wait_ready(url: str, proc: subprocess.Popen, timeout: float = 15.0) -> bool:
    """轮询登录页，直到靶场可用，或者子进程提前退出。"""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            return False
        try:
            with urllib.request.urlopen(url, timeout=1.0) as response:
                if response.status == 200:
                    return True
        except (urllib.error.URLError, OSError):
            time.sleep(0.15)
    return False


def main() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", line_buffering=True)
        except (AttributeError, ValueError):
            pass

    parser = argparse.ArgumentParser(description="一键运行本地暴力破解演示")
    parser.add_argument("--port", type=int, default=8900, help="靶场端口，默认 8900")
    parser.add_argument("--all", action="store_true", help="找出所有有效组合")
    parser.add_argument("--delay", type=float, default=0.0, help="每次尝试间隔秒数")
    args = parser.parse_args()

    log_path = HERE / "demo_server.log"
    log_file = open(log_path, "w", encoding="utf-8")
    server = subprocess.Popen(
        [sys.executable, "-u", str(HERE / "demo_server.py"), "--port", str(args.port)],
        cwd=str(HERE),
        stdout=log_file,
        stderr=subprocess.STDOUT,
    )

    base = f"http://127.0.0.1:{args.port}"
    print(f"[run] 启动靶场: {base}/login")
    try:
        if not wait_ready(f"{base}/login", server):
            print("[!] 靶场没有正常启动，服务日志如下：", file=sys.stderr)
            log_file.close()
            print(log_path.read_text(encoding="utf-8", errors="replace"), file=sys.stderr)
            sys.exit(1)

        print("[run] 靶场就绪，开始口令枚举……\n")
        command = [
            sys.executable,
            "-u",
            str(HERE / "bruteforce.py"),
            "--url",
            f"{base}/login",
            "--users",
            str(HERE / "wordlists" / "users.txt"),
            "--passwords",
            str(HERE / "wordlists" / "passwords.txt"),
            "--fail-text",
            "用户名或密码错误",
            "--csrf-field",
            "csrf_token",
            "--out",
            str(HERE / "found.txt"),
        ]
        if args.all:
            command.append("--all")
        if args.delay:
            command.extend(["--delay", str(args.delay)])

        result = subprocess.run(command, cwd=str(HERE))
        sys.exit(result.returncode)
    except KeyboardInterrupt:
        print("\n[run] 已中断", file=sys.stderr)
        sys.exit(130)
    finally:
        if server.poll() is None:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()
        log_file.close()
        print(f"[run] 靶场已停止（服务日志: {log_path.name}）")


if __name__ == "__main__":
    main()
