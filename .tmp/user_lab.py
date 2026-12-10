# -*- coding: utf-8 -*-
"""临时复现：code=0 失败 / code=1 成功 的自建靶场。"""
import secrets
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


SESSIONS: dict[str, str] = {}
USERS = {"admin": "admin123", "alice": "Summer2024!"}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _json(self, obj, sid=None):
        import json

        data = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        if sid:
            self.send_header("Set-Cookie", f"sid={sid}; Path=/; HttpOnly")
        self.end_headers()
        self.wfile.write(data)

    def _sid(self):
        raw = self.headers.get("Cookie") or ""
        for part in raw.split(";"):
            key, _, value = part.strip().partition("=")
            if key == "sid":
                return value
        return ""

    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        if path == "/api/me":
            if SESSIONS.get(self._sid()):
                self._json({"code": 1, "user": SESSIONS[self._sid()]})
            else:
                self._json({"code": 0, "msg": "未登录"})
            return
        if path == "/api/admin":
            user = SESSIONS.get(self._sid())
            if user == "admin":
                self._json({"code": 1, "data": ["admin", "alice"]})
            else:
                self._json({"code": 0, "msg": "需要管理员权限"})
            return
        self._json({"code": 0, "msg": "not found"})

    def do_POST(self):
        path = urllib.parse.urlsplit(self.path).path
        if path != "/login":
            self._json({"code": 0, "msg": "not found"})
            return
        length = int(self.headers.get("Content-Length") or 0)
        form = urllib.parse.parse_qs(self.rfile.read(length).decode())
        user = (form.get("username") or [""])[0].strip()
        password = (form.get("password") or [""])[0]
        if USERS.get(user) == password:
            sid = secrets.token_urlsafe(12)
            SESSIONS[sid] = user
            self._json({"code": 1, "msg": "ok", "user": user}, sid=sid)
        else:
            self._json({"code": 0, "msg": "用户名或密码错误"})


def main() -> int:
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    print(port)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
