#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
bruteforce.py —— 授权环境下的登录口令强度测试工具（教学用）。

只应对你自己的系统，或你拿到明确书面授权的系统使用。

示例（配合本目录的 demo_server.py）：
    python bruteforce.py --url http://127.0.0.1:8900/login \
        --users wordlists/users.txt --passwords wordlists/passwords.txt \
        --fail-text "用户名或密码错误" --csrf-field csrf_token
"""

from __future__ import annotations

import argparse
import html
import ipaddress
import re
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from http.cookiejar import CookieJar

DEFAULT_UA = "bruteforce-lab/1.0 (authorized local test)"


def _utf8_console() -> None:
    """让 Windows 控制台按 UTF-8 输出中文。"""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", line_buffering=True)
        except (AttributeError, ValueError):
            pass


# --------------------------------------------------------------------------
# 字典
# --------------------------------------------------------------------------
def read_list(path: str) -> list[str]:
    try:
        with open(path, encoding="utf-8-sig") as f:
            return [
                line.strip()
                for line in f
                if line.strip() and not line.lstrip().startswith("#")
            ]
    except OSError as exc:
        sys.exit(f"[!] 无法读取字典 {path}: {exc}")


# --------------------------------------------------------------------------
# CSRF
# --------------------------------------------------------------------------
def extract_input_value(body: str, field: str) -> str | None:
    """从 HTML 中找出指定 name 的 input 的 value，不依赖属性顺序。"""
    for tag in re.findall(r"<input\b[^>]*>", body, flags=re.I):
        attrs: dict[str, str] = {}
        for match in re.finditer(r'([\w:-]+)\s*=\s*(["\'])(.*?)\2', tag, flags=re.S):
            attrs[match.group(1).lower()] = match.group(3)
        if attrs.get("name") == field:
            return html.unescape(attrs.get("value", ""))
    return None


def fetch_csrf(opener, args) -> str:
    target = args.csrf_url or args.url
    request = urllib.request.Request(target, headers={"User-Agent": args.user_agent})
    try:
        with opener.open(request, timeout=args.timeout) as response:
            body = response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")
    except urllib.error.URLError as exc:
        raise RuntimeError(f"获取 CSRF token 失败: {exc.reason}") from exc

    value = extract_input_value(body, args.csrf_field)
    if value is None:
        raise RuntimeError(
            f"页面里找不到字段 {args.csrf_field!r}，请检查 --csrf-field 或 --csrf-url"
        )
    return value


# --------------------------------------------------------------------------
# 单次尝试
# --------------------------------------------------------------------------
def attempt(opener, args, username: str, password: str):
    data = dict(args.extra)
    data[args.user_field] = username
    data[args.pass_field] = password
    if args.csrf_field:
        data[args.csrf_field] = fetch_csrf(opener, args)

    payload = urllib.parse.urlencode(data).encode("utf-8")
    headers = {"User-Agent": args.user_agent, "Accept": "text/html,*/*"}

    if args.method == "GET":
        parts = urllib.parse.urlsplit(args.url)
        separator = "&" if parts.query else "?"
        request = urllib.request.Request(
            args.url + separator + payload.decode("ascii"), headers=headers
        )
    else:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        request = urllib.request.Request(args.url, data=payload, headers=headers)

    try:
        with opener.open(request, timeout=args.timeout) as response:
            return (
                response.status,
                response.geturl(),
                response.read().decode("utf-8", "replace"),
            )
    except urllib.error.HTTPError as exc:
        return exc.code, exc.geturl(), exc.read().decode("utf-8", "replace")


def is_success(args, status: int, final_url: str, body: str) -> bool:
    # 明显的拒绝/服务端错误一律算失败，避免把 500 页面误判为成功
    if status in (401, 403, 404) or status >= 500:
        return False
    if args.success_text and args.success_text in body:
        return True
    if args.success_url and args.success_url in final_url:
        return True
    if args.fail_text:
        return args.fail_text not in body
    if args.success_text or args.success_url:
        return False

    # 没有给任何判定标志时的兜底：被重定向离开登录路径视为成功
    login_path = urllib.parse.urlsplit(args.url).path
    final_path = urllib.parse.urlsplit(final_url).path
    return status < 400 and final_path != login_path


# --------------------------------------------------------------------------
# 目标范围检查
# --------------------------------------------------------------------------
def check_target(url: str, allow_public: bool) -> None:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https"):
        sys.exit("[!] URL 必须以 http:// 或 https:// 开头")
    host = parts.hostname
    if not host:
        sys.exit("[!] URL 中缺少主机名")

    try:
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        sys.exit("[!] URL 中的端口不合法")

    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        sys.exit(f"[!] 无法解析主机 {host}: {exc}")

    ips = {ipaddress.ip_address(info[4][0]) for info in infos}
    public = sorted(ip for ip in ips if ip.is_global)

    if public and not allow_public:
        listed = ", ".join(str(ip) for ip in public)
        sys.exit(
            f"[!] 目标 {host} 解析到公网地址: {listed}\n"
            "    本工具默认只允许回环/内网地址，防止误打到别人的系统。\n"
            "    如果你确实拥有该系统的书面授权，可加 --allow-public 再运行。"
        )
    if public:
        print(
            "[!] 目标是公网地址。请确认你已获得明确授权，并且只用于授权测试。",
            file=sys.stderr,
        )


# --------------------------------------------------------------------------
# 主流程
# --------------------------------------------------------------------------
def main() -> None:
    _utf8_console()
    parser = argparse.ArgumentParser(
        description="登录口令强度测试工具（仅限你拥有或获授权的系统）"
    )
    parser.add_argument("--url", required=True, help="登录请求地址，如 http://127.0.0.1:8900/login")
    parser.add_argument("--users", required=True, help="用户名字典文件，每行一个")
    parser.add_argument("--passwords", required=True, help="密码字典文件，每行一个")
    parser.add_argument("--user-field", default="username", help="用户名字段名，默认 username")
    parser.add_argument("--pass-field", default="password", help="密码字段名，默认 password")
    parser.add_argument("--method", choices=["POST", "GET"], default="POST", help="提交方式，默认 POST")
    parser.add_argument("--fail-text", help="响应中出现该文本表示登录失败")
    parser.add_argument("--success-text", help="响应中出现该文本表示登录成功")
    parser.add_argument("--success-url", help="最终 URL 中包含该文本表示登录成功")
    parser.add_argument(
        "--csrf-field",
        help="CSRF 隐藏字段名；设置后每次尝试前先 GET 页面取 token",
    )
    parser.add_argument(
        "--csrf-url",
        help="获取 CSRF token 的页面地址，默认与 --url 相同",
    )
    parser.add_argument(
        "--extra",
        action="append",
        default=[],
        metavar="K=V",
        help="附加的固定表单字段，可重复，如 --extra submit=1",
    )
    parser.add_argument("--user-agent", default=DEFAULT_UA, help="请求的 User-Agent")
    parser.add_argument("--delay", type=float, default=0.0, help="每次尝试间隔秒数，默认 0")
    parser.add_argument("--timeout", type=float, default=5.0, help="单次请求超时秒数，默认 5")
    parser.add_argument("--all", action="store_true", help="找到一组后继续，列出所有有效组合")
    parser.add_argument("--out", default="found.txt", help="命中结果写入的文件，默认 found.txt")
    parser.add_argument("--quiet", action="store_true", help="只输出命中结果，不打印每次失败")
    parser.add_argument(
        "--max-errors", type=int, default=10, help="连续网络错误达到该数就中止，默认 10"
    )
    parser.add_argument(
        "--allow-public",
        action="store_true",
        help="允许公网目标（仅限你已获得书面授权的系统）",
    )
    args = parser.parse_args()

    extra: dict[str, str] = {}
    for item in args.extra:
        if "=" not in item:
            sys.exit(f"[!] --extra 需要 K=V 格式: {item!r}")
        key, value = item.split("=", 1)
        extra[key] = value
    args.extra = extra

    check_target(args.url, args.allow_public)

    users = read_list(args.users)
    passwords = read_list(args.passwords)
    if not users or not passwords:
        sys.exit("[!] 用户名或密码字典为空")

    opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(CookieJar())
    )

    print(f"[*] 目标: {args.url}")
    print(
        f"[*] 用户名 {len(users)} 个 × 密码 {len(passwords)} 个"
        f" = 最多 {len(users) * len(passwords)} 次尝试"
    )
    if args.csrf_field:
        print(f"[*] CSRF 字段: {args.csrf_field}（每次尝试前刷新 token）")
    print()

    # 清空旧结果，避免上一次的命中混进来
    try:
        open(args.out, "w", encoding="utf-8").close()
    except OSError as exc:
        sys.exit(f"[!] 无法写入结果文件 {args.out}: {exc}")

    start = time.time()
    attempts = 0
    errors = 0
    found: list[tuple[str, str]] = []
    stop = False

    try:
        for username in users:
            if stop:
                break
            for password in passwords:
                attempts += 1
                try:
                    status, final_url, body = attempt(opener, args, username, password)
                    errors = 0
                except Exception as exc:  # noqa: BLE001 - 单次失败不应终止整体
                    errors += 1
                    print(
                        f"[!] 请求异常 ({errors}/{args.max_errors}): {exc}",
                        file=sys.stderr,
                    )
                    if errors >= args.max_errors:
                        print("[!] 连续错误过多，已中止。", file=sys.stderr)
                        stop = True
                        break
                    time.sleep(min(1.0, args.delay + 0.2))
                    continue

                if is_success(args, status, final_url, body):
                    found.append((username, password))
                    print(f"[+] 命中: {username}:{password}  (HTTP {status})")
                    try:
                        with open(args.out, "a", encoding="utf-8") as f:
                            f.write(f"{username}:{password}\n")
                    except OSError as exc:
                        print(f"[!] 写入结果失败: {exc}", file=sys.stderr)
                    if not args.all:
                        stop = True
                        break
                elif not args.quiet:
                    print(f"[-] {username}:{password}  (HTTP {status})")

                if args.delay > 0:
                    time.sleep(args.delay)
    except KeyboardInterrupt:
        print("\n[!] 用户中断", file=sys.stderr)
    finally:
        elapsed = time.time() - start
        rate = attempts / elapsed if elapsed > 0 else 0.0
        print(
            f"\n[*] 完成: {attempts} 次尝试，用时 {elapsed:.2f}s，"
            f"约 {rate:.1f} 次/秒"
        )
        if found:
            print(f"[*] 有效组合 {len(found)} 组，已写入 {args.out}")
            sys.exit(0)
        print("[*] 未发现有效组合。")
        sys.exit(1)


if __name__ == "__main__":
    main()
