# -*- coding: utf-8 -*-
"""临时检查：新旧靶场路由是否都在。"""
import sys
import urllib.error
import urllib.request

BASE = sys.argv[1]


def get(path, data=None, headers=None):
    request = urllib.request.Request(
        BASE + path, data=data, headers=headers or {"User-Agent": "check/1.0"}
    )
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            body = response.read()
            return response.status, response.headers.get("Content-Type", ""), body
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers.get("Content-Type", ""), exc.read()


def post(path, data: bytes, headers=None):
    return get(path, data=data, headers=headers)


checks = [
    ("GET", "/login", None, None, "普通表单登录页（旧）"),
    ("GET", "/api", None, None, "JSON 接口说明页（旧）"),
    ("GET", "/spa", None, None, "前端鉴权页（旧）"),
    ("GET", "/captcha", None, None, "图片验证码登录页（旧）"),
    ("GET", "/decoy/login", None, None, "假阳性诱饵页（旧）"),
    ("GET", "/store", None, None, "商城后台登录页（新）"),
]

for method, path, data, headers, note in checks:
    status, ctype, body = get(path, data, headers)
    print(f"{method:4} {path:16} -> HTTP {status}  {ctype[:40]:40} {note}")

status, ctype, body = post(
    "/api/login", b"username=admin&password=123456",
    {"User-Agent": "check/1.0", "Content-Type": "application/x-www-form-urlencoded"},
)
print(f"POST /api/login            -> HTTP {status}  {body[:60]!r}  （旧 JSON 登录）")

status, ctype, body = post(
    "/api/login", b"username=admin&password=admin123",
    {"User-Agent": "check/1.0", "Content-Type": "application/x-www-form-urlencoded"},
)
print(f"POST /api/login (correct)  -> HTTP {status}  {body[:60]!r}  （旧接口仍可用）")

status, ctype, body = post(
    "/store/passport/login", b"User[user_name]=admin&User[password]=admin123",
    {"User-Agent": "check/1.0", "Content-Type": "application/x-www-form-urlencoded"},
)
print(f"POST /store/passport/login -> HTTP {status}  {body[:70]!r}  （新接口，缺 AJAX 头）")
