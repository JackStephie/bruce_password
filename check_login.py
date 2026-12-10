#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""check_login.py —— 单次登录调试：按工具的方式发一次请求，打印响应与判定。

用法示例（把地址/账号/密码换成你自己的靶场）：

    python check_login.py --url http://127.0.0.1:9000/login \
        --user admin --password 123456 \
        --success-json code=1 --fail-json code=0

如果接口要 JSON 请求体（Content-Type: application/json），加 --json 再试一次：

    python check_login.py ... --json

退出码：0 能连上并打印结果；2 请求本身失败。
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.parse
import urllib.request
from http.cookiejar import CookieJar
from types import SimpleNamespace

import bruteforce as core


def main() -> int:
    parser = argparse.ArgumentParser(description="单次登录调试（仅限授权靶场）")
    parser.add_argument("--url", required=True, help="登录接口地址")
    parser.add_argument("--user", required=True)
    parser.add_argument("--password", required=True)
    parser.add_argument("--user-field", default="username")
    parser.add_argument("--pass-field", default="password")
    parser.add_argument("--method", choices=["POST", "GET"], default="POST")
    parser.add_argument("--extra", action="append", default=[], metavar="K=V")
    parser.add_argument("--csrf-field", default="")
    parser.add_argument("--csrf-url", default="")
    parser.add_argument("--success-json", default="")
    parser.add_argument("--fail-json", default="")
    parser.add_argument("--success-text", default="")
    parser.add_argument("--success-url", default="")
    parser.add_argument("--fail-text", default="")
    parser.add_argument(
        "--header",
        action="append",
        default=[],
        metavar="K: V",
        help="附加请求头，可重复，例如 --header \"X-Requested-With: XMLHttpRequest\"",
    )
    parser.add_argument("--json", action="store_true", help="用 JSON 请求体发送（排查接口格式）")
    args = parser.parse_args()

    extra: dict[str, str] = {}
    for item in args.extra:
        if "=" not in item:
            sys.exit(f"[!] --extra 需要 K=V: {item!r}")
        key, value = item.split("=", 1)
        extra[key] = value

    headers: dict[str, str] = {
        "User-Agent": core.DEFAULT_UA,
        "Accept": "application/json,text/html,*/*",
    }
    for item in args.header:
        key, sep, value = item.partition(":")
        if not sep:
            sys.exit(f"[!] --header 需要 'K: V' 格式: {item!r}")
        headers[key.strip()] = value.strip()

    data = dict(extra)
    data[args.user_field] = args.user
    data[args.pass_field] = args.password

    opener = core.build_opener(CookieJar())
    if args.csrf_field:
        namespace = SimpleNamespace(
            url=args.url,
            csrf_field=args.csrf_field,
            csrf_url=args.csrf_url or args.url,
            user_agent=core.DEFAULT_UA,
            timeout=5.0,
            csrf_required=False,
        )
        try:
            data[args.csrf_field] = core.fetch_csrf(opener, namespace)
            print(f"[*] 已从页面取到 CSRF: {args.csrf_field}")
        except Exception as exc:  # noqa: BLE001
            print(f"[!] 取 CSRF 失败（继续不带 token）: {exc}")

    print(f"[*] {args.method} {args.url}")
    print(f"[*] 字段: {args.user_field}={args.user!r}  {args.pass_field}={'*' * len(args.password)}")
    if args.header:
        print(f"[*] 附加请求头: {', '.join(args.header)}")
    if args.json:
        print("[*] 请求体: JSON（application/json）")
        print("[!] 注意：工具本身发的是表单格式；这一步只用来判断接口是不是只收 JSON")

    try:
        if args.json:
            payload = json.dumps(data, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json; charset=utf-8"
            request = urllib.request.Request(args.url, data=payload, headers=headers)
        else:
            payload = urllib.parse.urlencode(data).encode("utf-8")
            headers["Content-Type"] = "application/x-www-form-urlencoded"
            if args.method == "GET":
                separator = "&" if urllib.parse.urlsplit(args.url).query else "?"
                request = urllib.request.Request(
                    args.url + separator + payload.decode("ascii"), headers=headers
                )
            else:
                request = urllib.request.Request(args.url, data=payload, headers=headers)
        with opener.open(request, timeout=5.0) as response:
            status = response.status
            final_url = response.geturl()
            headers_obj = response.headers
            text = response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        status = exc.code
        final_url = exc.geturl()
        headers_obj = exc.headers
        text = exc.read().decode("utf-8", "replace")
    except (urllib.error.URLError, OSError) as exc:
        print(f"[!] 请求失败: {exc}")
        return 2

    print(f"\n[+] HTTP {status}  最终 URL: {final_url}")
    if headers_obj is not None:
        for name in ("Content-Type", "Set-Cookie", "Location"):
            value = headers_obj.get(name)
            if value:
                print(f"[+] {name}: {value}")
    print("[+] 响应正文（最多 2000 字符）:")
    print(text[:2000] if text.strip() else "(空)")

    parsed = core._json_load(text)
    print("\n[+] JSON 解析:", "成功" if parsed is not None else "失败（不是标准 JSON）")
    if isinstance(parsed, dict):
        print("[+] 顶层字段:", ", ".join(map(str, parsed.keys())))
        if "code" in parsed:
            print(f"[+] code = {parsed['code']!r}（类型 {type(parsed['code']).__name__}）")

    judge_args = SimpleNamespace(
        url=args.url,
        fail_json=args.fail_json,
        success_json=args.success_json,
        success_text=args.success_text,
        success_url=args.success_url,
        fail_text=args.fail_text,
        baseline=None,
    )
    judge = core._basic_judge(judge_args, status, final_url, text)
    label = {True: "成功", False: "失败", None: "判断不了（交给兜底/复验）"}[judge]
    print(f"\n[=] 工具按当前配置判定: {label}")

    if parsed is not None and judge is not True and args.success_json:
        print(
            "[*] 提示：如果服务端其实成功了，检查 success-json 的字段路径/值是否和响应完全一致，"
            "以及工具发的字段名/请求格式（Form vs JSON）是否正确。"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
