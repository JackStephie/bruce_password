# -*- coding: utf-8 -*-
"""临时验证：靶场图片验证码接口 + 登录校验。"""
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from http.cookiejar import CookieJar
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import demo_server


def main() -> int:
    server = demo_server.DemoServer(
        ("127.0.0.1", 0), demo_server.Handler, captcha_code="4821"
    )
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{port}"

    jar = CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))

    with opener.open(base + "/captcha/image") as response:
        data = response.read()
        ctype = response.headers.get("Content-Type")
    print("image:", ctype, len(data), "bytes", data[:8])
    (ROOT / ".tmp" / "captcha_sample.png").write_bytes(data)

    def login(user, password, code):
        payload = urllib.parse.urlencode(
            {"username": user, "password": password, "captcha": code}
        ).encode()
        request = urllib.request.Request(
            base + "/captcha/login",
            data=payload,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        try:
            with opener.open(request) as response:
                return response.status, response.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode("utf-8", "replace")

    # 每轮都先取一张新图（服务端会重置会话里的验证码）
    with opener.open(base + "/captcha/image"):
        status, body = login("admin", "admin123", "4821")
        print("正确验证码+正确口令:", status, "跳转到" if status == 303 else body[:40])

    with opener.open(base + "/captcha/image"):
        status, body = login("admin", "wrong", "4821")
        print("正确验证码+错误口令:", status, "用户名或密码错误" in body)

    with opener.open(base + "/captcha/image"):
        status, body = login("admin", "admin123", "0000")
        print("错误验证码:", status, "验证码错误" in body)

    server.shutdown()
    server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
