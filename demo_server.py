#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
demo_server.py —— 仅供本地教学使用的“故意脆弱”登录靶场。

故意保留的弱点（方便练习暴力破解）：
  * 没有速率限制、没有账户锁定
  * 密码明文比较
  * 登录失败会明确返回“用户名或密码错误”
  * 表单带 CSRF token，用来练习带 token 的提交
  * 普通用户登录后有个人主页（/profile），可以保存个性签名
  * 签名保存后进入“待审核”，管理员在 /admin/review 通过或驳回
  * 加 --unsafe-signature 时，审核页故意不转义签名（演示存储型 XSS）

另外还有一套“前端鉴权”示例（/spa），故意做错的地方是：
  * 登录接口只返回 {"code": 0}，既不下发 Cookie，也不记录服务端会话
  * 登录态完全由浏览器 localStorage 决定（前端 JS 判断 code === 0）
  * 数据接口 /spa/api/* 不检查任何登录态，谁访问都返回 code=0 和全量数据
  → 结果：不用口令、不碰后台，也能拿到数据（前端鉴权 = 没有鉴权）

默认只监听 127.0.0.1，避免误暴露到局域网或公网。
"""

from __future__ import annotations

import argparse
import html
import json
import secrets
import struct
import sys
import zlib
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from string import Template
from urllib.parse import parse_qs, urlsplit

# 演示账号：只用于本地靶场。第二个值是角色，用来演示“认证通过 ≠ 有权限”。
USERS = {
    "admin": ("admin123", "admin"),
    "alice": ("Summer2024!", "admin"),
    "bob": ("password", "user"),
    "test": ("test", "user"),
}

ROLE_NAMES = {"admin": "管理员", "user": "普通用户"}

SESSIONS: dict[str, dict[str, str | None]] = {}

# 个人主页签名：用户名 -> {"text": 签名内容, "status": pending / approved / rejected}
SIGNATURES: dict[str, dict[str, str]] = {}
SIG_STATUS = {"pending": "待审核", "approved": "已通过", "rejected": "已驳回"}


def sig_badge(status: str | None) -> str:
    """把签名状态渲染成一个小徽章。"""
    label = SIG_STATUS.get(status or "", "未设置")
    css = status if status in SIG_STATUS else "none"
    return f'<span class="badge {css}">{label}</span>'

# 前端鉴权示例（/spa）用的“员工资料”。这些数据本该只有管理员能看，
# 但 /spa/api/users 故意不校验任何登录态。
PROFILES = {
    "1001": {
        "uid": 1001,
        "user": "admin",
        "role": "admin",
        "email": "admin@lab.local",
        "last_login": "2026-11-20 09:12:33",
    },
    "1002": {
        "uid": 1002,
        "user": "alice",
        "role": "admin",
        "email": "alice@lab.local",
        "last_login": "2026-11-21 18:40:07",
    },
    "1003": {
        "uid": 1003,
        "user": "bob",
        "role": "user",
        "email": "bob@lab.local",
        "last_login": "2026-11-19 21:03:15",
    },
    "1004": {
        "uid": 1004,
        "user": "test",
        "role": "user",
        "email": "test@lab.local",
        "last_login": "2026-11-22 08:30:00",
    },
    "1005": {
        "uid": 1005,
        "user": "guest",
        "role": "guest",
        "email": "guest@lab.local",
        "last_login": "-",
    },
}

# 用户名 → uid，方便登录接口返回 data.uid
UID_BY_NAME = {profile["user"]: uid for uid, profile in PROFILES.items()}


# --------------------------------------------------------------------------
# 图片验证码：不依赖 Pillow，手写一个最小 PNG 生成器
# --------------------------------------------------------------------------
_CAPTCHA_FONT = {
    "0": ("01110", "10001", "10011", "10101", "11001", "10001", "01110"),
    "1": ("00100", "01100", "00100", "00100", "00100", "00100", "01110"),
    "2": ("01110", "10001", "00001", "00010", "00100", "01000", "11111"),
    "3": ("11110", "00001", "00001", "01110", "00001", "00001", "11110"),
    "4": ("00010", "00110", "01010", "10010", "11111", "00010", "00010"),
    "5": ("11111", "10000", "11110", "00001", "00001", "10001", "01110"),
    "6": ("00110", "01000", "10000", "11110", "10001", "10001", "01110"),
    "7": ("11111", "00001", "00010", "00100", "01000", "01000", "01000"),
    "8": ("01110", "10001", "10001", "01110", "10001", "10001", "01110"),
    "9": ("01110", "10001", "10001", "01111", "00001", "00010", "01100"),
}


def _png_chunk(kind: bytes, data: bytes) -> bytes:
    return (
        struct.pack(">I", len(data))
        + kind
        + data
        + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)
    )


def render_captcha_png(code: str) -> bytes:
    """把 4 位数字画成 132x48 的 PNG（点阵字 + 干扰线 + 噪点），人眼可读。"""
    width, height = 132, 48
    pixels = [
        [(245 - x // 10, 247 - x // 12, 250 - y // 12) for x in range(width)]
        for y in range(height)
    ]

    def put(x: int, y: int, rgb: tuple[int, int, int]) -> None:
        if 0 <= x < width and 0 <= y < height:
            pixels[y][x] = rgb

    # 干扰线
    for _ in range(4):
        x1, y1 = secrets.randbelow(width), secrets.randbelow(height)
        x2, y2 = secrets.randbelow(width), secrets.randbelow(height)
        steps = max(abs(x2 - x1), abs(y2 - y1), 1)
        color = (80 + secrets.randbelow(120), 60 + secrets.randbelow(120), 60 + secrets.randbelow(120))
        for i in range(steps):
            put(x1 + (x2 - x1) * i // steps, y1 + (y2 - y1) * i // steps, color)

    # 数字：5x7 点阵放大 4 倍
    scale = 4
    x = 10
    for ch in (code or "0000")[:4]:
        glyph = _CAPTCHA_FONT.get(ch, _CAPTCHA_FONT["0"])
        color = (secrets.randbelow(70), secrets.randbelow(70), 90 + secrets.randbelow(120))
        y_off = 3 + secrets.randbelow(7)
        for row, line in enumerate(glyph):
            for col, bit in enumerate(line):
                if bit == "1":
                    for dy in range(scale):
                        for dx in range(scale):
                            put(x + col * scale + dx, y_off + row * scale + dy, color)
        x += 5 * scale + 6

    # 噪点
    for _ in range(140):
        put(secrets.randbelow(width), secrets.randbelow(height), (85, 85, 110))

    raw = b"".join(b"\x00" + b"".join(bytes(px) for px in row) for row in pixels)
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", zlib.compress(raw, 6))
        + _png_chunk(b"IEND", b"")
    )


LOGIN_TEMPLATE = Template(
    """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>本地登录靶场</title>
<style>
  body { font-family: system-ui, "Microsoft YaHei", sans-serif; background: #f2f4f8;
         display: flex; min-height: 100vh; align-items: center; justify-content: center;
         margin: 0; }
  .card { background: #fff; padding: 36px 40px; border-radius: 14px; width: 320px;
          box-shadow: 0 10px 30px rgba(0,0,0,.08); }
  h1 { font-size: 20px; margin: 0 0 6px; }
  p.hint { color: #667085; font-size: 13px; margin: 0 0 20px; }
  label { display: block; font-size: 13px; margin: 14px 0 6px; color: #344054; }
  input[type=text], input[type=password] { width: 100%; box-sizing: border-box;
          padding: 10px 12px; border: 1px solid #d0d5dd; border-radius: 8px;
          font-size: 14px; }
  button { width: 100%; margin-top: 22px; padding: 11px; border: 0; border-radius: 8px;
           background: #2563eb; color: #fff; font-size: 15px; cursor: pointer; }
  button:hover { background: #1d4ed8; }
  .err { background: #fef3f2; color: #b42318; padding: 10px 12px; border-radius: 8px;
         font-size: 13px; margin-bottom: 6px; }
</style>
</head>
<body>
  <form class="card" method="post" action="/login">
    <h1>本地登录靶场</h1>
    <p class="hint">仅用于自有系统的授权安全测试</p>
    $error
    <label for="username">用户名</label>
    <input id="username" type="text" name="username" autocomplete="username" autofocus>
    <label for="password">密码</label>
    <input id="password" type="password" name="password" autocomplete="current-password">
    <input type="hidden" name="csrf_token" value="$csrf">
    <button type="submit">登录</button>
    <p class="hint" style="margin-top:16px">
      进阶示例：<a href="/api">JSON 接口 + 弹窗</a> ·
      <a href="/spa">前端鉴权（code=0）</a> ·
      <a href="/captcha">图片验证码登录</a> ·
      <a href="/store">商城后台（AJAX + 会话）</a> ·
      <a href="/decoy/login">假阳性诱饵页</a>
    </p>
  </form>
</body>
</html>
"""
)

CAPTCHA_TEMPLATE = Template(
    """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>图片验证码登录</title>
<style>
  body { font-family: system-ui, "Microsoft YaHei", sans-serif; background: #f2f4f8;
         display: flex; min-height: 100vh; align-items: center; justify-content: center;
         margin: 0; }
  .card { background: #fff; padding: 36px 40px; border-radius: 14px; width: 340px;
          box-shadow: 0 10px 30px rgba(0,0,0,.08); }
  h1 { font-size: 20px; margin: 0 0 6px; }
  p.hint { color: #667085; font-size: 13px; margin: 0 0 20px; }
  p.tip { color: #667085; font-size: 12px; margin: 6px 0 0; }
  label { display: block; font-size: 13px; margin: 14px 0 6px; color: #344054; }
  input[type=text], input[type=password] { width: 100%; box-sizing: border-box;
          padding: 10px 12px; border: 1px solid #d0d5dd; border-radius: 8px;
          font-size: 14px; }
  .cap { display: flex; gap: 8px; align-items: center; }
  .cap input { flex: 1; }
  .cap img { height: 42px; border: 1px solid #d0d5dd; border-radius: 6px;
             cursor: pointer; background: #fff; }
  button { width: 100%; margin-top: 22px; padding: 11px; border: 0; border-radius: 8px;
           background: #2563eb; color: #fff; font-size: 15px; cursor: pointer; }
  button:hover { background: #1d4ed8; }
  .err { background: #fef3f2; color: #b42318; padding: 10px 12px; border-radius: 8px;
         font-size: 13px; margin-bottom: 6px; }
  a { color: #2563eb; }
</style>
</head>
<body>
  <form class="card" method="post" action="/captcha/login">
    <h1>图片验证码登录</h1>
    <p class="hint">验证码能挡住脚本爆破吗？用它练手</p>
    $error
    <label for="username">用户名</label>
    <input id="username" type="text" name="username" autocomplete="username" autofocus>
    <label for="password">密码</label>
    <input id="password" type="password" name="password" autocomplete="current-password">
    <label for="captcha">验证码</label>
    <div class="cap">
      <input id="captcha" type="text" name="captcha" autocomplete="off" maxlength="6">
      <img src="/captcha/image" alt="验证码" title="点一下换一张"
           onclick="this.src='/captcha/image?t='+Date.now()">
    </div>
    <p class="tip">看不清就点图片换一张。验证码与当前会话绑定，一次性使用。</p>
    <button type="submit">登录</button>
    <p class="hint" style="margin-top:16px">
      <a href="/login">普通登录</a> · <a href="/api">JSON 接口</a> ·
      <a href="/spa">前端鉴权</a>
    </p>
  </form>
</body>
</html>
"""
)


STORE_LOGIN_TEMPLATE = Template(
    """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>商城后台登录（本地靶场）</title>
<style>
  body { font-family: system-ui, "Microsoft YaHei", sans-serif; background: #f2f4f8;
         display: flex; min-height: 100vh; align-items: center; justify-content: center;
         margin: 0; }
  .card { background: #fff; padding: 32px 36px; border-radius: 14px; width: 340px;
          box-shadow: 0 10px 30px rgba(0,0,0,.08); }
  h1 { font-size: 19px; margin: 0 0 6px; }
  p.hint { color: #667085; font-size: 13px; margin: 0 0 18px; }
  label { display: block; font-size: 13px; margin: 12px 0 6px; color: #344054; }
  input { width: 100%; box-sizing: border-box; padding: 10px 12px;
          border: 1px solid #d0d5dd; border-radius: 8px; font-size: 14px; }
  button { width: 100%; margin-top: 18px; padding: 11px; border: 0; border-radius: 8px;
           background: #2563eb; color: #fff; font-size: 15px; cursor: pointer; }
  #msg { margin-top: 12px; font-size: 13px; color: #b42318; min-height: 18px; }
  code { background: #f2f4f8; padding: 1px 5px; border-radius: 4px; font-size: 12px; }
</style>
</head>
<body>
  <form class="card" id="f">
    <h1>商城后台登录</h1>
    <p class="hint">本地靶场：模拟 PHP 商城的 AJAX 登录接口</p>
    <label for="user">账号</label>
    <input id="user" name="User[user_name]" autocomplete="username" value="admin">
    <label for="pwd">密码</label>
    <input id="pwd" name="User[password]" type="password" autocomplete="current-password">
    <button type="submit">登录</button>
    <div id="msg"></div>
    <p class="hint" style="margin-top:16px">
      这个接口故意要求 <code>X-Requested-With: XMLHttpRequest</code>，
      并且要先打开本页拿到会话 Cookie。工具里对应“附加请求头”和“预访问地址”。
    </p>
  </form>
  <script>
    document.getElementById('f').addEventListener('submit', async (e) => {
      e.preventDefault();
      const body = new URLSearchParams(new FormData(e.target));
      const res = await fetch('/store/passport/login', {
        method: 'POST',
        headers: {
          'X-Requested-With': 'XMLHttpRequest',
          'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8'
        },
        body: body
      });
      const data = await res.json();
      document.getElementById('msg').textContent = data.msg || '';
      if (data.code === 1) { location.href = '/welcome'; }
    });
  </script>
</body>
</html>
"""
)


WELCOME_TEMPLATE = Template(
    """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>登录成功</title>
<style>
  body { font-family: system-ui, "Microsoft YaHei", sans-serif; background: #f2f4f8;
         display: flex; min-height: 100vh; align-items: center; justify-content: center;
         margin: 0; }
  .card { background: #fff; padding: 36px 40px; border-radius: 14px; width: 360px;
          box-shadow: 0 10px 30px rgba(0,0,0,.08); }
  h1 { font-size: 20px; margin: 0 0 10px; color: #067647; }
  p { color: #475467; font-size: 14px; }
  a { display: inline-block; margin-top: 16px; color: #2563eb; font-size: 14px; }
</style>
</head>
<body>
  <div class="card">
    <h1>登录成功</h1>
    <p>欢迎，<strong>$user</strong>。这个页面就是暴力破解成功的判定标志。</p>
    <p>当前角色：<strong>$role</strong></p>
    $adminlink
    <a href="/profile">个人主页</a> · <a href="/logout">退出登录</a>
  </div>
</body>
</html>
"""
)

ADMIN_TEMPLATE = Template(
    """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>管理后台</title>
<style>
  body { font-family: system-ui, "Microsoft YaHei", sans-serif; background: #f2f4f8;
         min-height: 100vh; margin: 0; padding: 40px; }
  .card { background: #fff; padding: 28px 32px; border-radius: 14px; max-width: 620px;
          margin: 0 auto; box-shadow: 0 10px 30px rgba(0,0,0,.08); }
  h1 { font-size: 20px; margin: 0 0 6px; color: #b42318; }
  p.hint { color: #667085; font-size: 13px; margin: 0 0 18px; }
  table { width: 100%; border-collapse: collapse; font-size: 14px; }
  th, td { text-align: left; padding: 8px 6px; border-bottom: 1px solid #eaecf0; }
  th { color: #475467; font-weight: 600; }
  a { color: #2563eb; font-size: 14px; }
</style>
</head>
<body>
  <div class="card">
    <h1>管理后台 · 只有管理员能看</h1>
    <p class="hint">普通用户直接访问这里应当被拒绝（403）——这就是“认证通过 ≠ 有权限”。</p>
    <table>
      <tr><th>账号</th><th>角色</th></tr>
      $rows
    </table>
    <p><a href="/admin/review">签名审核（$pending_count）</a> ·
       <a href="/welcome">返回</a> · <a href="/logout">退出登录</a></p>
  </div>
</body>
</html>
"""
)


PROFILE_TEMPLATE = Template(
    """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>个人主页</title>
<style>
  body { font-family: system-ui, "Microsoft YaHei", sans-serif; background: #f2f4f8;
         min-height: 100vh; margin: 0; padding: 40px; }
  .card { background: #fff; padding: 28px 32px; border-radius: 14px; max-width: 560px;
          margin: 0 auto; box-shadow: 0 10px 30px rgba(0,0,0,.08); }
  h1 { font-size: 20px; margin: 0 0 6px; }
  p.hint { color: #667085; font-size: 13px; margin: 0 0 16px; }
  .meta { font-size: 14px; color: #344054; margin: 0 0 6px; }
  .badge { display: inline-block; padding: 2px 10px; border-radius: 999px;
           font-size: 12px; margin-left: 6px; }
  .pending { background: #fffaeb; color: #b54708; }
  .approved { background: #ecfdf3; color: #067647; }
  .rejected { background: #fef3f2; color: #b42318; }
  .none { background: #f2f4f8; color: #667085; }
  label { display: block; font-size: 13px; margin: 18px 0 6px; color: #344054; }
  textarea { width: 100%; box-sizing: border-box; min-height: 96px; padding: 10px 12px;
             border: 1px solid #d0d5dd; border-radius: 8px; font-size: 14px;
             font-family: inherit; resize: vertical; }
  button { margin-top: 14px; padding: 10px 18px; border: 0; border-radius: 8px;
           background: #2563eb; color: #fff; font-size: 14px; cursor: pointer; }
  button:hover { background: #1d4ed8; }
  .msg { background: #ecfdf3; color: #067647; padding: 10px 12px; border-radius: 8px;
         font-size: 13px; margin-bottom: 14px; }
  .err { background: #fef3f2; color: #b42318; padding: 10px 12px; border-radius: 8px;
         font-size: 13px; margin-bottom: 14px; }
  a { color: #2563eb; font-size: 14px; }
</style>
</head>
<body>
  <div class="card">
    <h1>个人主页</h1>
    <p class="hint">普通用户登录后可以看到自己的主页；签名保存后需要管理员审核。</p>
    $msg
    <p class="meta">账号：<strong>$user</strong></p>
    <p class="meta">角色：<strong>$role</strong></p>
    <p class="meta">签名状态：$status_badge</p>
    <form method="post" action="/profile/sig">
      <label for="sig">个性签名</label>
      <textarea id="sig" name="sig" maxlength="500"
                placeholder="写点什么，保存后等待管理员审核">$sig</textarea>
      <input type="hidden" name="csrf_token" value="$csrf">
      <button type="submit">保存签名</button>
    </form>
    <p style="margin-top:18px">
      <a href="/welcome">返回首页</a>$review_link · <a href="/logout">退出登录</a>
    </p>
  </div>
</body>
</html>
"""
)


REVIEW_TEMPLATE = Template(
    """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>签名审核</title>
<style>
  body { font-family: system-ui, "Microsoft YaHei", sans-serif; background: #f2f4f8;
         min-height: 100vh; margin: 0; padding: 40px; }
  .card { background: #fff; padding: 28px 32px; border-radius: 14px; max-width: 860px;
          margin: 0 auto; box-shadow: 0 10px 30px rgba(0,0,0,.08); }
  h1 { font-size: 20px; margin: 0 0 6px; color: #b42318; }
  p.hint { color: #667085; font-size: 13px; margin: 0 0 16px; }
  table { width: 100%; border-collapse: collapse; font-size: 14px; }
  th, td { text-align: left; padding: 10px 6px; border-bottom: 1px solid #eaecf0;
           vertical-align: top; }
  th { color: #475467; font-weight: 600; }
  .sig { word-break: break-all; color: #344054; }
  .badge { display: inline-block; padding: 2px 10px; border-radius: 999px; font-size: 12px; }
  .pending { background: #fffaeb; color: #b54708; }
  .approved { background: #ecfdf3; color: #067647; }
  .rejected { background: #fef3f2; color: #b42318; }
  .none { background: #f2f4f8; color: #667085; }
  button { padding: 6px 12px; border: 0; border-radius: 6px; font-size: 13px;
           cursor: pointer; margin-right: 6px; }
  .ok { background: #067647; color: #fff; }
  .no { background: #b42318; color: #fff; }
  .msg { background: #ecfdf3; color: #067647; padding: 10px 12px; border-radius: 8px;
         font-size: 13px; margin-bottom: 14px; }
  a { color: #2563eb; font-size: 14px; }
</style>
</head>
<body>
  <div class="card">
    <h1>签名审核 · 仅管理员可见</h1>
    <p class="hint">用户保存签名后状态为“待审核”，管理员在这里通过或驳回。$unsafe_hint</p>
    $msg
    <table>
      <tr><th>账号</th><th>角色</th><th>签名</th><th>状态</th><th>操作</th></tr>
      $rows
    </table>
    <p style="margin-top:18px">
      <a href="/admin">返回管理后台</a> · <a href="/welcome">返回首页</a>
    </p>
  </div>
</body>
</html>
"""
)


API_TEMPLATE = """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>本地靶场 · JSON 接口</title>
<style>
  body { font-family: system-ui, "Microsoft YaHei", sans-serif; background: #f2f4f8;
         display: flex; min-height: 100vh; align-items: center; justify-content: center;
         margin: 0; }
  .card { background: #fff; padding: 36px 40px; border-radius: 14px; width: 340px;
          box-shadow: 0 10px 30px rgba(0,0,0,.08); }
  h1 { font-size: 20px; margin: 0 0 6px; }
  p.hint { color: #667085; font-size: 13px; margin: 0 0 18px; }
  label { display: block; font-size: 13px; margin: 14px 0 6px; color: #344054; }
  input { width: 100%; box-sizing: border-box; padding: 10px 12px;
          border: 1px solid #d0d5dd; border-radius: 8px; font-size: 14px; }
  button { width: 100%; margin-top: 22px; padding: 11px; border: 0; border-radius: 8px;
           background: #2563eb; color: #fff; font-size: 15px; cursor: pointer; }
  code { background: #f2f4f8; padding: 1px 5px; border-radius: 4px; font-size: 12px; }
</style>
</head>
<body>
  <form class="card" id="f" method="post" action="/api/login">
    <h1>JSON 登录接口</h1>
    <p class="hint">
      服务端只返回 JSON；<b>“登录成功”四个字由前端 JS 拼出来</b>，
      所以按响应正文匹配文本会失效。
    </p>
    <label for="username">用户名</label>
    <input id="username" name="username" autocomplete="username" autofocus>
    <label for="password">密码</label>
    <input id="password" name="password" type="password">
    <button type="submit">登录</button>
    <p class="hint" style="margin-top:18px">
      正确判据：<code>--success-json code=0</code>，
      或复验 <code>/api/me</code>。直接调接口：
      <code>POST /api/login</code>
    </p>
  </form>
<script>
document.getElementById('f').addEventListener('submit', async (event) => {
  event.preventDefault();
  const form = new FormData(event.target);
  const res = await fetch('/api/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams(form)
  });
  const data = await res.json();
  // 弹窗文案在这里拼出来，服务端响应里没有“登录成功”这几个字
  alert(data.code === 0 ? '登录成功' : data.msg);
  if (data.code === 0) { location.href = '/welcome'; }
});
</script>
</body>
</html>
"""


SPA_TEMPLATE = """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>前端鉴权示例 · 登录</title>
<style>
  body { font-family: system-ui, "Microsoft YaHei", sans-serif; background: #f2f4f8;
         display: flex; min-height: 100vh; align-items: center; justify-content: center;
         margin: 0; }
  .card { background: #fff; padding: 36px 40px; border-radius: 14px; width: 340px;
          box-shadow: 0 10px 30px rgba(0,0,0,.08); }
  h1 { font-size: 20px; margin: 0 0 6px; }
  p.hint { color: #667085; font-size: 13px; margin: 0 0 18px; line-height: 1.6; }
  label { display: block; font-size: 13px; margin: 14px 0 6px; color: #344054; }
  input { width: 100%; box-sizing: border-box; padding: 10px 12px;
          border: 1px solid #d0d5dd; border-radius: 8px; font-size: 14px; }
  button { width: 100%; margin-top: 22px; padding: 11px; border: 0; border-radius: 8px;
           background: #7c3aed; color: #fff; font-size: 15px; cursor: pointer; }
  code { background: #f2f4f8; padding: 1px 5px; border-radius: 4px; font-size: 12px; }
  .err { background: #fef3f2; color: #b42318; padding: 10px 12px; border-radius: 8px;
         font-size: 13px; }
</style>
</head>
<body>
  <form class="card" id="f">
    <h1>前端鉴权示例</h1>
    <p class="hint">
      登录态由前端 <code>localStorage</code> 决定：服务端既不下发 Cookie，
      也不记录会话，只回一个 <code>code</code>。
    </p>
    <div id="msg" class="err" hidden></div>
    <label for="username">用户名</label>
    <input id="username" name="username" autocomplete="username" autofocus>
    <label for="password">密码</label>
    <input id="password" name="password" type="password">
    <button type="submit">登录</button>
    <p class="hint" style="margin-top:18px">
      判据只有一行：<code>data.code === 0</code><br>
      登录接口：<code>POST /spa/api/login</code><br>
      数据接口：<code>GET /spa/api/users</code>
    </p>
  </form>
<script>
const form = document.getElementById('f');
const msg = document.getElementById('msg');

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  msg.hidden = true;
  const payload = new URLSearchParams(new FormData(form));
  const res = await fetch('/spa/api/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: payload
  });
  const data = await res.json();
  // 关键就在这里：登录态完全由这一行决定。
  // 服务端没有 Set-Cookie，也没有会话表，改掉这个 code 就等于“登录成功”。
  if (data.code === 0) {
    localStorage.setItem('lab.auth', JSON.stringify(data.data));
    location.href = '/spa/app';
  } else {
    msg.textContent = data.msg;
    msg.hidden = false;
  }
});
</script>
</body>
</html>
"""

SPA_APP_TEMPLATE = """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>前端鉴权示例 · 控制台</title>
<style>
  body { font-family: system-ui, "Microsoft YaHei", sans-serif; background: #f2f4f8;
         min-height: 100vh; margin: 0; padding: 40px; box-sizing: border-box; }
  .card { background: #fff; padding: 28px 32px; border-radius: 14px; max-width: 720px;
          margin: 0 auto; box-shadow: 0 10px 30px rgba(0,0,0,.08); }
  h1 { font-size: 20px; margin: 0 0 8px; color: #7c3aed; }
  p { color: #475467; font-size: 14px; line-height: 1.7; }
  p.hint { color: #667085; font-size: 13px; }
  table { width: 100%; border-collapse: collapse; font-size: 14px; margin-top: 12px; }
  th, td { text-align: left; padding: 8px 6px; border-bottom: 1px solid #eaecf0; }
  th { color: #475467; font-weight: 600; }
  code { background: #f2f4f8; padding: 1px 5px; border-radius: 4px; font-size: 12px; }
  a { color: #7c3aed; font-size: 14px; }
</style>
</head>
<body>
  <div class="card">
    <div id="gate">
      <h1>请先登录</h1>
      <p>这只是页面上的一段 JS 在检查 <code>localStorage</code>，服务端没有做任何校验。</p>
      <p class="hint">
        换个角度想：这个 HTML 服务器本来就发给所有人，
        “登录后才看得到”只是前端 <code>hidden</code> 属性而已。
      </p>
      <p><a href="/spa">去登录</a></p>
    </div>

    <div id="panel" hidden>
      <h1>员工控制台</h1>
      <p>当前登录：<strong id="who">-</strong></p>
      <p class="hint">
        这份“登录态”只存在浏览器 localStorage 里；下表来自
        <code>GET /spa/api/users</code>，该接口不检查登录态。
      </p>
      <table>
        <thead><tr><th>工号</th><th>账号</th><th>角色</th><th>邮箱</th></tr></thead>
        <tbody id="rows"></tbody>
      </table>
      <p><a href="#" id="logout">退出登录</a></p>
    </div>
  </div>
<script>
const gate = document.getElementById('gate');
const panel = document.getElementById('panel');
const raw = localStorage.getItem('lab.auth');

function renderRows(rows) {
  const tbody = document.getElementById('rows');
  tbody.textContent = '';
  (rows || []).forEach((row) => {
    const tr = document.createElement('tr');
    [row.uid, row.user, row.role, row.email].forEach((value) => {
      const td = document.createElement('td');
      td.textContent = String(value);
      tr.appendChild(td);
    });
    tbody.appendChild(tr);
  });
}

if (!raw) {
  gate.hidden = false;
} else {
  gate.hidden = true;
  panel.hidden = false;
  let auth = {};
  try { auth = JSON.parse(raw) || {}; } catch (err) { auth = {}; }
  document.getElementById('who').textContent =
    (auth.user || '未知') + ' / ' + (auth.role || '未知');
  fetch('/spa/api/users')
    .then((res) => res.json())
    .then((data) => renderRows(data.data));
}

document.getElementById('logout').addEventListener('click', (event) => {
  event.preventDefault();
  localStorage.removeItem('lab.auth');
  location.reload();
});
</script>
</body>
</html>
"""


class DemoServer(ThreadingHTTPServer):
    # Windows 下 SO_REUSEADDR 会允许两个进程绑同一端口，导致请求打到别的服务。
    # 关掉它，端口被占用时直接报错，避免“看起来启动成功、实际访问的是别人”。
    allow_reuse_address = False
    daemon_threads = True

    def __init__(
        self,
        server_address,
        handler_class,
        captcha_code: str | None = None,
        unsafe_signature: bool = False,
    ):
        super().__init__(server_address, handler_class)
        # 测试时可以把验证码固定成已知值；None 表示每次随机
        self.captcha_code = captcha_code
        # 为 True 时，审核页故意不转义签名（演示存储型 XSS，仅本地教学）
        self.unsafe_signature = unsafe_signature


class Handler(BaseHTTPRequestHandler):
    server_version = "DemoLogin/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):  # noqa: A002
        # 窗口版 exe 里 stderr 可能为 None；这里不需要逐请求日志，直接静默。
        pass

    # ---------- 会话 ----------
    def _session(self):
        sid = None
        raw = self.headers.get("Cookie")
        if raw:
            jar = SimpleCookie()
            try:
                jar.load(raw)
                morsel = jar.get("sid")
                if morsel:
                    sid = morsel.value
            except Exception:
                pass

        sess = SESSIONS.get(sid) if sid else None
        if sess is None:
            sid = secrets.token_urlsafe(24)
            sess = {"csrf": secrets.token_urlsafe(24), "user": None, "role": None}
            SESSIONS[sid] = sess
            self._new_sid = sid
        else:
            self._new_sid = None
        return sid, sess

    # ---------- 响应 ----------
    def _send(self, status, body, cookie_sid=None, extra_headers=None):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        if cookie_sid:
            self.send_header("Set-Cookie", f"sid={cookie_sid}; Path=/; HttpOnly; SameSite=Lax")
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def _redirect(self, location, cookie_sid=None):
        self.send_response(303)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        if cookie_sid:
            self.send_header("Set-Cookie", f"sid={cookie_sid}; Path=/; HttpOnly; SameSite=Lax")
        self.end_headers()

    def _send_json(self, status, obj, cookie_sid=None):
        data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        if cookie_sid:
            self.send_header("Set-Cookie", f"sid={cookie_sid}; Path=/; HttpOnly; SameSite=Lax")
        self.end_headers()
        self.wfile.write(data)

    def _welcome_page(self, user: str, role: str | None) -> str:
        role_text = ROLE_NAMES.get(role or "", "访客")
        admin_link = '<a href="/admin">进入管理后台</a><br>' if role == "admin" else ""
        return WELCOME_TEMPLATE.substitute(
            user=html.escape(str(user)), role=role_text, adminlink=admin_link
        )

    # ---------- 路由 ----------
    def do_GET(self):
        path = urlsplit(self.path).path

        if path == "/":
            self._redirect("/login")
            return

        if path == "/login":
            _sid, sess = self._session()
            body = LOGIN_TEMPLATE.substitute(error="", csrf=sess["csrf"])
            self._send(200, body, cookie_sid=self._new_sid)
            return

        if path == "/welcome":
            _sid, sess = self._session()
            if not sess["user"]:
                self._redirect("/login")
                return
            body = self._welcome_page(str(sess["user"]), sess.get("role"))
            self._send(200, body, cookie_sid=self._new_sid)
            return

        # ---- 个人主页：登录后可见，签名保存后进入待审核 ----
        if path == "/profile":
            _sid, sess = self._session()
            if not sess["user"]:
                self._redirect("/login")
                return
            query = parse_qs(urlsplit(self.path).query)
            msg_key = (query.get("msg") or [""])[0]
            msg = {
                "saved": '<div class="msg">签名已保存，等待管理员审核。</div>',
                "cleared": '<div class="msg">签名已清空。</div>',
                "too_long": '<div class="err">签名最长 500 个字符。</div>',
            }.get(msg_key, "")
            rec = SIGNATURES.get(str(sess["user"]))
            body = PROFILE_TEMPLATE.substitute(
                msg=msg,
                user=html.escape(str(sess["user"])),
                role=ROLE_NAMES.get(sess.get("role") or "", "访客"),
                status_badge=sig_badge(rec["status"] if rec else None),
                sig=html.escape(rec["text"] if rec else ""),
                csrf=sess["csrf"],
                review_link=(
                    ' · <a href="/admin/review">签名审核</a>'
                    if sess.get("role") == "admin"
                    else ""
                ),
            )
            self._send(200, body, cookie_sid=self._new_sid)
            return

        # ---- 管理后台：只有 role=admin 才能看，普通用户 403 ----
        if path == "/admin":
            _sid, sess = self._session()
            if not sess["user"]:
                self._redirect("/login")
                return
            if sess.get("role") != "admin":
                self._send(
                    403,
                    '<h1>403 需要管理员权限</h1><p><a href="/welcome">返回</a></p>',
                    cookie_sid=self._new_sid,
                )
                return
            rows = "".join(
                f"<tr><td>{html.escape(name)}</td>"
                f"<td>{ROLE_NAMES.get(role, role)}</td></tr>"
                for name, (_pwd, role) in USERS.items()
            )
            pending = sum(
                1 for rec in SIGNATURES.values() if rec["status"] == "pending"
            )
            self._send(
                200,
                ADMIN_TEMPLATE.substitute(rows=rows, pending_count=str(pending)),
                cookie_sid=self._new_sid,
            )
            return

        # ---- 签名审核：只有管理员能看，普通用户 403 ----
        if path == "/admin/review":
            _sid, sess = self._session()
            if not sess["user"]:
                self._redirect("/login")
                return
            if sess.get("role") != "admin":
                self._send(
                    403,
                    '<h1>403 需要管理员权限</h1><p><a href="/welcome">返回</a></p>',
                    cookie_sid=self._new_sid,
                )
                return
            query = parse_qs(urlsplit(self.path).query)
            msg = (
                '<div class="msg">审核结果已保存。</div>'
                if (query.get("msg") or [""])[0] == "done"
                else ""
            )
            unsafe = bool(getattr(self.server, "unsafe_signature", False))
            rows = []
            for name, (_pwd, role) in USERS.items():
                rec = SIGNATURES.get(name)
                if rec:
                    # unsafe_signature=True 时故意不转义，用来演示存储型 XSS
                    sig_cell = (
                        f'<td class="sig">{rec["text"]}</td>'
                        if unsafe
                        else f'<td class="sig">{html.escape(rec["text"])}</td>'
                    )
                    actions = ""
                    if rec["status"] == "pending":
                        actions = (
                            '<form method="post" action="/admin/review" '
                            'style="display:inline">'
                            f'<input type="hidden" name="user" value="{html.escape(name)}">'
                            '<input type="hidden" name="action" value="approve">'
                            f'<input type="hidden" name="csrf_token" value="{sess["csrf"]}">'
                            '<button class="ok" type="submit">通过</button></form>'
                            '<form method="post" action="/admin/review" '
                            'style="display:inline">'
                            f'<input type="hidden" name="user" value="{html.escape(name)}">'
                            '<input type="hidden" name="action" value="reject">'
                            f'<input type="hidden" name="csrf_token" value="{sess["csrf"]}">'
                            '<button class="no" type="submit">驳回</button></form>'
                        )
                else:
                    sig_cell = '<td class="sig">—</td>'
                    actions = ""
                rows.append(
                    f"<tr><td>{html.escape(name)}</td>"
                    f"<td>{ROLE_NAMES.get(role, role)}</td>"
                    f"{sig_cell}<td>{sig_badge(rec['status'] if rec else None)}</td>"
                    f"<td>{actions}</td></tr>"
                )
            body = REVIEW_TEMPLATE.substitute(
                msg=msg,
                rows="".join(rows),
                unsafe_hint=(
                    "<br><b>教学模式：签名未转义（--unsafe-signature），"
                    "可用于演示存储型 XSS。</b>"
                    if unsafe
                    else ""
                ),
            )
            self._send(200, body, cookie_sid=self._new_sid)
            return

        if path == "/logout":
            _sid, sess = self._session()
            sess["user"] = None
            sess["role"] = None
            self._redirect("/login")
            return

        # ---- JSON 接口示例：成功只体现在 code 字段上 ----
        if path == "/api":
            _sid, _sess = self._session()
            self._send(200, API_TEMPLATE, cookie_sid=self._new_sid)
            return

        if path == "/api/me":
            _sid, sess = self._session()
            if sess["user"]:
                self._send_json(
                    200,
                    {"code": 0, "user": sess["user"], "role": sess.get("role")},
                )
            else:
                self._send_json(200, {"code": 401, "msg": "未登录"})
            return

        # ---- 需要管理员权限的接口：普通用户拿到 403 ----
        if path == "/api/admin/users":
            _sid, sess = self._session()
            if not sess["user"]:
                self._send_json(401, {"code": 401, "msg": "未登录"})
                return
            if sess.get("role") != "admin":
                self._send_json(403, {"code": 403, "msg": "需要管理员权限"})
                return
            self._send_json(
                200,
                {
                    "code": 0,
                    "data": [
                        {"user": name, "role": role}
                        for name, (_pwd, role) in USERS.items()
                    ],
                },
            )
            return

        # ---- 前端鉴权示例：登录页 / 控制台 / 三个“不校验登录态”的接口 ----
        if path == "/spa":
            self._send(200, SPA_TEMPLATE)
            return

        if path == "/spa/app":
            # 故意不做服务端鉴权：整页永远原样返回，登录态只存在浏览器 localStorage 里
            self._send(200, SPA_APP_TEMPLATE)
            return

        if path == "/spa/api/users":
            # 故意不校验登录态：谁访问都返回 code=0 + 全量员工资料
            self._send_json(
                200, {"code": 0, "msg": "ok", "data": list(PROFILES.values())}
            )
            return

        if path == "/spa/api/profile":
            # 故意不校验登录态，uid 还可任意指定（越权读任意用户）
            query = parse_qs(urlsplit(self.path).query)
            key = (query.get("uid") or [""])[0].strip()
            uid = key if key in PROFILES else UID_BY_NAME.get(key, "")
            profile = PROFILES.get(uid)
            if profile is None:
                self._send_json(200, {"code": 404, "msg": "用户不存在"})
            else:
                self._send_json(200, {"code": 0, "msg": "ok", "data": profile})
            return

        # ---- 图片验证码示例：页面 + 图片 + 校验 ----
        if path == "/captcha":
            _sid, _sess = self._session()
            self._send(
                200,
                CAPTCHA_TEMPLATE.substitute(error=""),
                cookie_sid=self._new_sid,
            )
            return

        if path == "/captcha/image":
            _sid, sess = self._session()
            code = self.server.captcha_code or f"{secrets.randbelow(9000) + 1000}"
            sess["captcha"] = code
            data = render_captcha_png(code)
            self.send_response(200)
            self.send_header("Content-Type", "image/png")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            if self._new_sid:
                self.send_header(
                    "Set-Cookie", f"sid={self._new_sid}; Path=/; HttpOnly; SameSite=Lax"
                )
            self.end_headers()
            self.wfile.write(data)
            return

        # ---- 商城后台风格：嵌套字段 + AJAX 头 + 会话 Cookie ----
        if path == "/store":
            _sid, sess = self._session()
            sess["store_warm"] = True
            self._send(
                200, STORE_LOGIN_TEMPLATE.substitute(), cookie_sid=self._new_sid
            )
            return

        # ---- 假阳性诱饵：无论凭据对错都返回 200 + 成功页外观，但从不建会话 ----
        if path in ("/decoy", "/decoy/login"):
            self._session()
            self._send(200, self._welcome_page("guest", None))
            return

        self._send(404, "<h1>404 Not Found</h1>")

    def _read_body(self) -> str:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0:
            return ""
        return self.rfile.read(length).decode("utf-8", "replace")

    def _api_login(self):
        """JSON 登录接口：成功/失败都返回 HTTP 200，只用 code 区分。"""
        raw = self._read_body()
        content_type = (self.headers.get("Content-Type") or "").lower()
        data: dict[str, str] = {}

        if "json" in content_type:
            try:
                loaded = json.loads(raw or "{}")
            except ValueError:
                loaded = None
            if isinstance(loaded, dict):
                data = {str(key): str(value) for key, value in loaded.items()}
        else:
            form = parse_qs(raw, keep_blank_values=True)
            data = {key: values[0] for key, values in form.items()}

        _sid, sess = self._session()
        username = data.get("username", "").strip()
        password = data.get("password", "")

        if username in USERS and secrets.compare_digest(USERS[username][0], password):
            sess["user"] = username
            sess["role"] = USERS[username][1]
            self._send_json(
                200,
                {
                    "code": 0,
                    "msg": "ok",
                    "data": {"token": secrets.token_hex(8), "role": sess["role"]},
                },
                cookie_sid=self._new_sid,
            )
            return

        # 失败也返回 200：这就是“HTTP 200 不代表成功”的教学样本
        self._send_json(200, {"code": 1001, "msg": "用户名或密码错误"})

    def _spa_login(self):
        """前端鉴权示例的登录接口：只回 code，既不建会话也不下发 Cookie。"""
        raw = self._read_body()
        content_type = (self.headers.get("Content-Type") or "").lower()
        data: dict[str, str] = {}

        if "json" in content_type:
            try:
                loaded = json.loads(raw or "{}")
            except ValueError:
                loaded = None
            if isinstance(loaded, dict):
                data = {str(key): str(value) for key, value in loaded.items()}
        else:
            form = parse_qs(raw, keep_blank_values=True)
            data = {key: values[0] for key, values in form.items()}

        username = data.get("username", "").strip()
        password = data.get("password", "")

        if username in USERS and secrets.compare_digest(USERS[username][0], password):
            uid = UID_BY_NAME.get(username, "")
            profile = PROFILES.get(uid, {})
            # 注意：这里没有 _session()，也没有 cookie_sid，服务端不记任何登录态
            self._send_json(
                200,
                {
                    "code": 0,
                    "msg": "ok",
                    "data": {
                        "uid": profile.get("uid"),
                        "user": username,
                        "role": USERS[username][1],
                        "token": secrets.token_hex(8),
                    },
                },
            )
            return

        self._send_json(200, {"code": 1001, "msg": "用户名或密码错误"})

    def _store_login(self):
        """商城后台风格：必须带 AJAX 头，而且要先用 GET /store 建立会话。"""
        form = parse_qs(self._read_body(), keep_blank_values=True)
        _sid, sess = self._session()

        if self.headers.get("X-Requested-With") != "XMLHttpRequest":
            self._send_json(200, {"code": 0, "msg": "非法请求"})
            return
        if not sess.get("store_warm"):
            self._send_json(200, {"code": 0, "msg": "会话已过期，请刷新页面"})
            return

        user = (form.get("User[user_name]") or [""])[0].strip()
        password = (form.get("User[password]") or [""])[0]
        if user in USERS and secrets.compare_digest(USERS[user][0], password):
            sess["user"] = user
            sess["role"] = USERS[user][1]
            self._send_json(
                200,
                {
                    "code": 1,
                    "msg": "登录成功",
                    "url": "index.php?s=/store/index/index",
                    "data": [],
                },
                cookie_sid=self._new_sid,
            )
            return
        self._send_json(200, {"code": 0, "msg": "账号或密码错误"})

    def _captcha_login(self):
        """图片验证码登录：验证码一次性、与 sid 绑定；错了直接回“验证码错误”。"""
        form = parse_qs(self._read_body(), keep_blank_values=True)
        _sid, sess = self._session()
        username = form.get("username", [""])[0].strip()
        password = form.get("password", [""])[0]
        captcha = form.get("captcha", [""])[0].strip()
        expected = sess.pop("captcha", None)

        if not expected or captcha.upper() != str(expected).upper():
            self._send(
                200,
                CAPTCHA_TEMPLATE.substitute(
                    error='<div class="err">验证码错误，请重试</div>'
                ),
                cookie_sid=self._new_sid,
            )
            return

        if username in USERS and secrets.compare_digest(USERS[username][0], password):
            sess["user"] = username
            sess["role"] = USERS[username][1]
            self._redirect("/welcome", cookie_sid=self._new_sid)
            return

        self._send(
            200,
            CAPTCHA_TEMPLATE.substitute(
                error='<div class="err">用户名或密码错误</div>'
            ),
            cookie_sid=self._new_sid,
        )

    # ---------- 个人主页 / 签名审核 ----------
    def _save_signature(self):
        form = parse_qs(self._read_body(), keep_blank_values=True)
        _sid, sess = self._session()
        if not sess["user"]:
            self._redirect("/login")
            return
        if form.get("csrf_token", [""])[0] != sess["csrf"]:
            self._send(400, "<h1>CSRF token 校验失败</h1>")
            return
        sig = form.get("sig", [""])[0].strip()
        if len(sig) > 500:
            self._redirect("/profile?msg=too_long")
            return
        if not sig:
            SIGNATURES.pop(str(sess["user"]), None)
            self._redirect("/profile?msg=cleared")
            return
        # 每次保存都重新进入“待审核”，需要管理员再确认一次
        SIGNATURES[str(sess["user"])] = {"text": sig, "status": "pending"}
        self._redirect("/profile?msg=saved")

    def _review_signature(self):
        form = parse_qs(self._read_body(), keep_blank_values=True)
        _sid, sess = self._session()
        if not sess["user"]:
            self._redirect("/login")
            return
        if sess.get("role") != "admin":
            self._send(
                403, '<h1>403 需要管理员权限</h1><p><a href="/welcome">返回</a></p>'
            )
            return
        if form.get("csrf_token", [""])[0] != sess["csrf"]:
            self._send(400, "<h1>CSRF token 校验失败</h1>")
            return
        target = form.get("user", [""])[0].strip()
        action = form.get("action", [""])[0].strip()
        rec = SIGNATURES.get(target)
        if rec is not None:
            if action == "approve":
                rec["status"] = "approved"
            elif action == "reject":
                rec["status"] = "rejected"
        self._redirect("/admin/review?msg=done")

    def do_POST(self):
        path = urlsplit(self.path).path
        if path == "/api/login":
            self._api_login()
            return
        if path == "/spa/api/login":
            self._spa_login()
            return
        if path == "/store/passport/login":
            self._store_login()
            return
        if path == "/captcha/login":
            self._captcha_login()
            return
        if path == "/decoy/login":
            self._session()
            self._send(200, self._welcome_page("guest", None))
            return
        if path == "/profile/sig":
            self._save_signature()
            return
        if path == "/admin/review":
            self._review_signature()
            return
        if path != "/login":
            self._send(404, "<h1>404 Not Found</h1>")
            return

        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        raw = self.rfile.read(length).decode("utf-8", "replace")
        form = parse_qs(raw, keep_blank_values=True)

        _sid, sess = self._session()
        csrf = form.get("csrf_token", [""])[0]
        username = form.get("username", [""])[0].strip()
        password = form.get("password", [""])[0]

        if csrf != sess["csrf"]:
            self._send(400, "<h1>CSRF token 校验失败</h1>")
            return

        if username in USERS and secrets.compare_digest(USERS[username][0], password):
            sess["user"] = username
            sess["role"] = USERS[username][1]
            self._redirect("/welcome", cookie_sid=self._new_sid)
            return

        self._send(
            200,
            LOGIN_TEMPLATE.substitute(
                error='<div class="err">用户名或密码错误</div>',
                csrf=sess["csrf"],
            ),
            cookie_sid=self._new_sid,
        )


def main():
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", line_buffering=True)
        except (AttributeError, ValueError):
            pass

    parser = argparse.ArgumentParser(description="本地登录靶场（仅限授权测试）")
    parser.add_argument("--host", default="127.0.0.1", help="监听地址，默认 127.0.0.1")
    parser.add_argument("--port", type=int, default=8900, help="监听端口，默认 8900")
    parser.add_argument(
        "--unsafe-signature",
        action="store_true",
        help="审核页故意不转义签名（演示存储型 XSS，仅本地教学）",
    )
    args = parser.parse_args()

    try:
        server = DemoServer(
            (args.host, args.port),
            Handler,
            unsafe_signature=args.unsafe_signature,
        )
    except OSError as exc:
        sys.exit(
            f"[!] 无法监听 {args.host}:{args.port}（{exc}）。\n"
            "    端口可能已被占用，换一个：python demo_server.py --port 8900"
        )

    print(f"[demo] 靶场已启动: http://{args.host}:{args.port}/login")
    print("[demo] 仅限本地授权测试，按 Ctrl+C 停止")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[demo] 已停止")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
