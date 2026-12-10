#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
bruteforce.py —— 授权环境下的登录口令强度测试工具（教学用）。

只应对你自己的系统，或你拿到明确书面授权的系统使用。

示例（配合本目录的 demo_server.py）：
    python bruteforce.py --url http://127.0.0.1:8900/login \
        --users wordlists/users.txt --passwords wordlists/passwords.txt \
        --fail-text "用户名或密码错误" --csrf-field csrf_token

只做接口体检（不跑字典）：
    python bruteforce.py --url http://127.0.0.1:8900/api/login --diagnose
"""

from __future__ import annotations

import argparse
import hashlib
import html
import ipaddress
import json
import os
import re
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from http.cookiejar import CookieJar

DEFAULT_UA = "bruteforce-lab/1.0 (authorized local test)"


def make_ssl_context(insecure: bool = False):
    """HTTPS 请求用的 SSL 上下文。

    insecure=True 时关闭证书校验（等价 curl -k），只用于你拥有或获授权的
    自签名/内部 CA 靶场；生产环境请保持默认校验。
    """
    context = ssl.create_default_context()
    if insecure:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def build_opener(jar: CookieJar | None = None, insecure: bool = False):
    """统一构造 opener：共用 Cookie 容器，必要时放宽 HTTPS 证书校验。"""
    handlers: list[urllib.request.BaseHandler] = [
        urllib.request.HTTPCookieProcessor(jar if jar is not None else CookieJar())
    ]
    if insecure:
        handlers.append(urllib.request.HTTPSHandler(context=make_ssl_context(True)))
    return urllib.request.build_opener(*handlers)


def request_headers(
    args, accept: str = "*/*", content_type: str | None = None
) -> dict[str, str]:
    """基础请求头 + 用户自定义请求头（--header），可用于 X-Requested-With 等。"""
    headers = {"User-Agent": args.user_agent, "Accept": accept}
    for key, value in (getattr(args, "headers", None) or {}).items():
        headers[key] = value
    if content_type and not any(key.lower() == "content-type" for key in headers):
        headers["Content-Type"] = content_type
    return headers


def warmup_session(opener, args, url: str) -> None:
    """每次尝试前先 GET 一个页面（通常是登录页），让服务端把会话 Cookie 种上。"""
    request = urllib.request.Request(
        url, headers=request_headers(args, "text/html,*/*")
    )
    try:
        with opener.open(request, timeout=args.timeout) as response:
            response.read()
    except urllib.error.HTTPError as exc:
        try:
            exc.read()
        except Exception:  # noqa: BLE001
            pass
    except (urllib.error.URLError, OSError) as exc:
        raise RuntimeError(f"预访问失败（{url}）：{exc}") from exc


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


class CsrfFieldMissing(RuntimeError):
    """页面里找不到配置的 CSRF 字段：多半是这个接口根本不需要 CSRF。"""

    def __init__(self, field: str):
        super().__init__(f"页面里找不到字段 {field!r}")
        self.field = field


def fetch_csrf(opener, args) -> str:
    target = args.csrf_url or args.url
    request = urllib.request.Request(
        target, headers=request_headers(args, "text/html,*/*")
    )
    try:
        with opener.open(request, timeout=args.timeout) as response:
            body = response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")
    except urllib.error.URLError as exc:
        raise RuntimeError(f"获取 CSRF token 失败: {exc.reason}") from exc

    value = extract_input_value(body, args.csrf_field)
    if value is None:
        raise CsrfFieldMissing(args.csrf_field)
    return value


def list_hidden_fields(body: str) -> list[str]:
    """列出页面里所有 hidden input 的 name，用于体检时说明有没有 CSRF。"""
    names: list[str] = []
    for tag in re.findall(r"<input\b[^>]*>", body, flags=re.I):
        attrs: dict[str, str] = {}
        for match in re.finditer(r'([\w:-]+)\s*=\s*(["\'])(.*?)\2', tag, flags=re.S):
            attrs[match.group(1).lower()] = match.group(3)
        if attrs.get("type", "").lower() == "hidden" and attrs.get("name"):
            names.append(attrs["name"])
    return names


def _parent_url(url: str) -> str:
    """把 /simple/login 变成 /simple，用来找“登录页”而不是接口本身。"""
    parts = urllib.parse.urlsplit(url)
    parent_path = parts.path.rsplit("/", 1)[0] or "/"
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parent_path, "", ""))


def _fetch_login_page(opener, args) -> str:
    """找一个带表单的页面回来（优先 csrf-url，其次 url 本身，最后上一级目录）。"""
    candidates: list[str] = []
    if getattr(args, "csrf_url", ""):
        candidates.append(args.csrf_url)
    candidates.append(args.url)
    parent = _parent_url(args.url)
    if parent not in candidates:
        candidates.append(parent)

    for url in candidates:
        try:
            request = urllib.request.Request(
                url, headers=request_headers(args, "text/html,*/*")
            )
            with opener.open(request, timeout=args.timeout) as response:
                body = response.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            try:
                body = exc.read().decode("utf-8", "replace")
            except Exception:  # noqa: BLE001
                body = ""
        except Exception:  # noqa: BLE001
            body = ""

        if "<input" in body.lower():
            return body
    return ""


# --------------------------------------------------------------------------
# 图片验证码（可选：没有验证码就整块留空）
# --------------------------------------------------------------------------
class CaptchaError(Exception):
    """取验证码图片或识别失败。"""


class CaptchaCancelled(Exception):
    """用户取消了验证码输入。"""


def _captcha_suffix(content_type: str) -> str:
    mapping = {
        "image/png": ".png",
        "image/jpeg": ".jpg",
        "image/jpg": ".jpg",
        "image/gif": ".gif",
        "image/bmp": ".bmp",
        "image/webp": ".webp",
    }
    return mapping.get((content_type or "").split(";")[0].strip().lower(), ".png")


def _solve_with_command(cmd: str, image_path: str, timeout: float) -> str:
    """把图片路径交给外部识别命令，取 stdout 的第一行。"""
    if "{image}" in cmd:
        command = cmd.replace("{image}", image_path)
    else:
        command = f'{cmd} "{image_path}"'
    try:
        completed = subprocess.run(
            command,
            shell=True,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=max(10.0, timeout * 2),
        )
    except subprocess.TimeoutExpired as exc:
        raise CaptchaError(f"验证码识别命令超时（{exc}）") from exc
    except OSError as exc:
        raise CaptchaError(f"验证码识别命令启动失败：{exc}") from exc

    if completed.returncode != 0:
        lines = (completed.stderr or "").strip().splitlines()
        detail = lines[-1] if lines else ""
        raise CaptchaError(
            f"验证码识别命令返回 {completed.returncode}" + (f"：{detail}" if detail else "")
        )

    lines = [
        line.strip() for line in (completed.stdout or "").splitlines() if line.strip()
    ]
    if not lines:
        raise CaptchaError("验证码识别命令没有输出任何结果（应打印到 stdout）")
    return lines[0]


def _recognize_captcha(image_path: str, args) -> str:
    """按“GUI 回调 → 外部命令 → 命令行手动输入”的顺序取识别结果。"""
    asker = getattr(args, "captcha_ask", None)
    if callable(asker):
        answer = (asker(image_path) or "").strip()
        if not answer:
            raise CaptchaCancelled("没有输入验证码，已停止")
        return answer

    cmd = (getattr(args, "captcha_cmd", "") or "").strip()
    if cmd:
        return _solve_with_command(cmd, image_path, args.timeout)

    if getattr(args, "captcha_manual", False):
        print(
            f"\n[?] 请打开验证码图片并输入内容：{image_path}", file=sys.stderr
        )
        try:
            answer = input("验证码: ").strip()
        except EOFError as exc:
            raise CaptchaCancelled("没有可用的标准输入，已停止") from exc
        if not answer:
            raise CaptchaCancelled("没有输入验证码，已停止")
        return answer

    raise CaptchaError(
        "没有配置验证码识别方式：用 --captcha-cmd 指定识别命令，或加 --captcha-manual"
    )


def fetch_captcha_text(opener, args) -> str:
    """取一张验证码图片并识别成文本。

    注意：图片请求和登录请求必须共用同一个 Cookie 容器，否则服务端不认。
    """
    url = resolve_url(args.url, getattr(args, "captcha_url", "") or "")
    if not url:
        raise CaptchaError("没有配置验证码图片地址")

    request = urllib.request.Request(
        url, headers=request_headers(args, "image/*,*/*;q=0.8")
    )
    try:
        with opener.open(request, timeout=args.timeout) as response:
            raw = response.read()
            suffix = _captcha_suffix(response.headers.get("Content-Type", ""))
    except urllib.error.HTTPError as exc:
        raise CaptchaError(f"取验证码图片失败：HTTP {exc.code}") from exc
    except (urllib.error.URLError, OSError) as exc:
        raise CaptchaError(f"取验证码图片失败：{exc}") from exc

    if not raw:
        raise CaptchaError("验证码图片是空的（0 字节）")

    handle, path = tempfile.mkstemp(prefix="bf-captcha-", suffix=suffix)
    try:
        with os.fdopen(handle, "wb") as fp:
            fp.write(raw)
        answer = _recognize_captcha(path, args)
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass

    answer = answer.strip()
    if not answer:
        raise CaptchaError("验证码识别结果为空")
    return answer


# --------------------------------------------------------------------------
# 单次尝试
# --------------------------------------------------------------------------
def attempt_detail(opener, args, username: str, password: str):
    """同 attempt，但额外返回响应头，供体检模式使用。"""
    data = dict(args.extra)
    data[args.user_field] = username
    data[args.pass_field] = password

    # 有些站点要求先打开登录页拿到会话 Cookie，再提交登录
    warmup = resolve_url(args.url, getattr(args, "warmup_url", "") or "")
    if warmup:
        warmup_session(opener, args, warmup)

    if args.csrf_field:
        try:
            data[args.csrf_field] = fetch_csrf(opener, args)
        except CsrfFieldMissing:
            if getattr(args, "csrf_required", False):
                raise
            # 页面没有这个字段：说明这个接口不需要 CSRF，自动改成不带 token
            args.csrf_field = ""
            args.csrf_downgraded = True

    # 图片验证码放在 CSRF 之后取：保证用的是同一会话里最新的一张图
    captcha_field = getattr(args, "captcha_field", "") or ""
    if captcha_field and getattr(args, "captcha_url", ""):
        data[captcha_field] = fetch_captcha_text(opener, args)

    payload = urllib.parse.urlencode(data).encode("utf-8")

    if args.method == "GET":
        parts = urllib.parse.urlsplit(args.url)
        separator = "&" if parts.query else "?"
        headers = request_headers(args, "text/html,*/*")
        request = urllib.request.Request(
            args.url + separator + payload.decode("ascii"), headers=headers
        )
    else:
        headers = request_headers(
            args, "text/html,*/*", "application/x-www-form-urlencoded"
        )
        request = urllib.request.Request(args.url, data=payload, headers=headers)

    try:
        with opener.open(request, timeout=args.timeout) as response:
            return (
                response.status,
                response.geturl(),
                response.read().decode("utf-8", "replace"),
                response.headers,
            )
    except urllib.error.HTTPError as exc:
        return (
            exc.code,
            exc.geturl(),
            exc.read().decode("utf-8", "replace"),
            exc.headers,
        )


def attempt(opener, args, username: str, password: str):
    status, final_url, body, _headers = attempt_detail(opener, args, username, password)
    return status, final_url, body


_BLOCK_MARKERS = (
    "too many requests",
    "rate limit",
    "请求过于频繁",
    "操作过于频繁",
    "验证码错误",
    "请输入验证码",
    "captcha required",
    "captcha is required",
    "account locked",
    "账号已锁定",
    "账号已被锁定",
    "尝试次数过多",
    "csrf verification failed",
    "csrf 校验失败",
    "csrf token missing",
    "access denied",
    "请求被拒绝",
)


def looks_blocked(status: int, body: str) -> bool:
    """判断响应是不是限流、验证码或锁定页面，避免把它当成登录成功。"""
    if status == 429:
        return True
    text = body.lower()
    return any(marker in text for marker in _BLOCK_MARKERS)


_CAPTCHA_MARKERS = (
    "验证码错误",
    "验证码不正确",
    "请输入验证码",
    "captcha required",
    "captcha is required",
)


def looks_captcha_error(status: int, body: str) -> bool:
    """只命中“验证码错误”这类提示。

    配了验证码识别时，识别错一张是正常现象，继续试下一组即可；
    而限流、锁定页面仍然按 blocked 处理，直接停。
    """
    if status == 429:
        return False
    text = body.lower()
    return any(marker in text for marker in _CAPTCHA_MARKERS)


# --------------------------------------------------------------------------
# JSON 字段 / 基线 / 会话复验
# --------------------------------------------------------------------------
_MISSING = object()


def _json_load(body: str):
    """解析 JSON；不是 JSON 就返回 None，不抛异常。"""
    try:
        return json.loads(body)
    except (TypeError, ValueError):
        return None


def json_extract(data, path: str):
    """按 a.b.c 从 JSON 里取值，取不到返回 _MISSING。"""
    current = data
    for part in path.split("."):
        if isinstance(current, dict):
            if part not in current:
                return _MISSING
            current = current[part]
        elif isinstance(current, list) and part.lstrip("-").isdigit():
            index = int(part)
            if not -len(current) <= index < len(current):
                return _MISSING
            current = current[index]
        else:
            return _MISSING
    return current


def split_kv(spec: str) -> tuple[str, str]:
    """把 code=0 拆成 ("code", "0")。"""
    key, sep, value = spec.partition("=")
    if not sep or not key.strip():
        raise ValueError(f"需要 KEY=VALUE 格式: {spec!r}")
    return key.strip(), value.strip()


def _field_matches(data, spec: str) -> bool:
    """字段存在且取到的值等于期望值才算命中。"""
    key, expected = split_kv(spec)
    got = json_extract(data, key)
    if got is _MISSING:
        return False
    if isinstance(got, bool):
        return str(got).lower() == expected.lower()
    return str(got).strip() == expected


def json_rule_match(body: str, spec: str) -> bool | None:
    """True/False = 字段命中/未命中；None = 响应不是 JSON，无法判断。"""
    data = _json_load(body)
    if data is None:
        return None
    return _field_matches(data, spec)


def json_rule_state(body: str, spec: str) -> bool | None:
    """失败判据用的三态取值。

    True  = 字段值等于期望值（命中，说明就是这种失败）
    False = 字段在、但值不同（不是这种失败，可反推成功）
    None  = 响应不是 JSON，或字段压根不存在，这一条判不了
    """
    data = _json_load(body)
    if data is None:
        return None
    key, _expected = split_kv(spec)
    if json_extract(data, key) is _MISSING:
        return None
    return _field_matches(data, spec)


def sample_failure(opener, args) -> dict | None:
    """用随机凭据打一次，拿到“必然失败”的真实响应（status / url / body）。"""
    username = f"__probe_{secrets.token_hex(4)}__"
    password = secrets.token_urlsafe(12)
    try:
        status, final_url, body = attempt(opener, args, username, password)
    except Exception:  # noqa: BLE001 - 采样失败就不启用依赖它的判断
        return None
    return {"status": status, "url": final_url, "body": body}


def check_fail_json(opener, args) -> tuple[bool, str]:
    """核对“失败 JSON 字段”是否真的描述失败响应，返回 (能否继续, 说明)。

    这个判据的方向是“命中即失败，其余都是成功”。如果把成功响应的字段值
    填进来（例如 msg=登录成功），所有失败响应都会因为“值不同”被反推成
    成功，跑出来一片假阳性。所以开跑前先用随机凭据打一枪，拿真实失败
    响应对一遍：对不上就直接停下，让人先把字段改对。
    """
    spec = getattr(args, "fail_json", "") or ""
    if not spec:
        return True, ""

    sample = sample_failure(opener, args)
    if sample is None:
        return False, (
            "[!] 没法用随机凭据采样失败响应，无法核对“失败 JSON 字段”。\n"
            "    请检查登录地址和网络后重试，或先清空这个字段、改用成功判据。"
        )

    body = sample["body"]
    state = json_rule_state(body, spec)
    key, _expected = split_kv(spec)
    if state is True:
        return True, f"[*] 失败 JSON 字段已核对：随机凭据的响应确实命中 {spec}"

    actual = json_extract(_json_load(body), key)
    actual_text = "（没有这个字段）" if actual is _MISSING else json.dumps(
        actual, ensure_ascii=False
    )
    snippet = " ".join(body.split())[:160]

    if state is False:
        return False, (
            f"[!] “失败 JSON 字段”和真实失败响应对不上：{key} 实际是 {actual_text}，"
            f"你填的是 {spec}。\n"
            "    最常见的原因是填反了：把“成功”的 JSON 填进了“失败 JSON 字段”。\n"
            "    按现在的填法，凡是该字段值不同的响应都会被判成成功，"
            "会把大量失败组合报成命中。\n"
            f"    随机凭据的真实响应：{snippet}\n"
            "    请改成失败响应里的值，例如 code=1001、msg=用户名或密码错误。\n"
            "    如果该站不同失败原因返回不同 code（如“用户不存在”和“密码错误”），"
            "请勾选“跳过失败 JSON 字段自检”或加 --no-fail-json-check 再跑。"
        )

    return False, (
        f"[!] “失败 JSON 字段”在这个目标上没法用：随机凭据的响应不是 JSON，"
        f"或者里面没有 {key} 字段。\n"
        "    这个判据只能判断 JSON 响应。可以改用“失败标志文本”，"
        "或者改成“成功 JSON 字段”/“成功 URL（复验）”。\n"
        f"    随机凭据的真实响应：{snippet}"
    )


def probe_baseline(opener, args) -> dict | None:
    """用随机凭据打一次，拿到“必然失败”的基准响应，用于识别假阳性。"""
    sample = sample_failure(opener, args)
    if sample is None:
        return None
    body = sample["body"]
    return {
        "status": sample["status"],
        "url": sample["url"],
        "length": len(body),
        "sha1": hashlib.sha1(body.encode("utf-8", "replace")).hexdigest(),
    }


def _same_as_baseline(baseline, status: int, final_url: str, body: str) -> bool:
    if not baseline:
        return False
    return (
        baseline["status"] == status
        and baseline["url"] == final_url
        and baseline["length"] == len(body)
        and baseline["sha1"] == hashlib.sha1(body.encode("utf-8", "replace")).hexdigest()
    )


def _basic_judge(args, status: int, final_url: str, body: str) -> bool | None:
    """三态判断：True 成功 / False 失败 / None 表示这套判据判断不了。"""
    # 明显的拒绝/服务端错误一律算失败，避免把异常页面误判为成功
    if status in (400, 401, 403, 404, 405, 429) or status >= 500:
        return False
    if looks_blocked(status, body):
        return False

    # 与“必然失败”的基准页字节级相同，说明这次尝试没有任何状态变化
    if _same_as_baseline(getattr(args, "baseline", None), status, final_url, body):
        return False

    # 失败 JSON 字段先判：命中就一定失败，不能被后面的成功判据翻转
    fail_spec = getattr(args, "fail_json", "") or ""
    fail_state = json_rule_state(body, fail_spec) if fail_spec else None
    if fail_state is True:
        return False

    # JSON 字段是最硬的判据：有些站点成功/失败都返回 200，只在 code 里区分
    spec = getattr(args, "success_json", "") or ""
    if spec:
        matched = json_rule_match(body, spec)
        if matched is not None:
            # None 说明响应不是 JSON，继续往下用文本判断
            return matched

    # 只要填了成功标志，就必须真的出现；不再拿“失败标志不存在”兜底
    if args.success_text or args.success_url:
        if args.success_text and args.success_text in body:
            return True
        if args.success_url and args.success_url in final_url:
            return True
        return False

    if args.fail_text:
        return args.fail_text not in body

    # 只填了失败 JSON 字段时：字段在、值不同，说明不是那种失败 → 成功
    if fail_state is False:
        return True

    # 没配任何判据：这一层判断不了，交给复验地址或下面的兜底
    return None


def _redirect_left_login(args, status: int, final_url: str) -> bool:
    """兜底：被重定向离开登录路径就当作成功。"""
    login_path = urllib.parse.urlsplit(args.url).path
    final_path = urllib.parse.urlsplit(final_url).path
    return status < 400 and final_path != login_path


def _basic_success(args, status: int, final_url: str, body: str) -> bool:
    """兼容旧调用的两态版本：判断不了时退回“是否跳转离开登录页”。"""
    judge = _basic_judge(args, status, final_url, body)
    if judge is None:
        return _redirect_left_login(args, status, final_url)
    return judge


def _verify_judge(args, status: int, final_url: str, body: str) -> bool:
    """只看“成功 URL”返回的内容来判断，这是复验专用的判据。"""
    if status in (400, 401, 403, 404, 405, 429) or status >= 500:
        return False
    if looks_blocked(status, body):
        return False

    # 复验专用 JSON 字段优先级最高：例如登录后 /api/me 返回 {"code":0,...}
    spec = getattr(args, "verify_json", "") or ""
    if spec:
        matched = json_rule_match(body, spec)
        return bool(matched)  # None（不是 JSON）也视为未登录

    verify_text = getattr(args, "verify_text", "") or ""
    if verify_text:
        return verify_text in body

    return _basic_success(args, status, final_url, body)


def resolve_url(base: str, target: str) -> str:
    """把 /api/me 这类相对路径补成完整 URL；已经是完整 URL 的原样返回。"""
    target = (target or "").strip()
    if not target:
        return ""
    parts = urllib.parse.urlsplit(target)
    if parts.scheme and parts.netloc:
        return target
    if target.startswith("//"):
        return f"{urllib.parse.urlsplit(base).scheme}:{target}"
    return urllib.parse.urljoin(base, target)


def verify_session(opener, args) -> bool:
    """用同一个会话再访问一次“只有登录后才能看”的地址。

    登录接口本身不返回 JSON 时，就靠这个地址的 JSON 来判定：
    带着 Cookie 能看到 {"code":0}，才算真的登录成功。
    """
    url = resolve_url(args.url, getattr(args, "verify_url", "") or "")
    if not url:
        return True

    request = urllib.request.Request(
        url, headers=request_headers(args, "*/*")
    )
    try:
        with opener.open(request, timeout=args.timeout) as response:
            v_status = response.status
            v_url = response.geturl()
            v_body = response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        v_status, v_url = exc.code, exc.geturl()
        try:
            v_body = exc.read().decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            v_body = ""
    except (urllib.error.URLError, OSError):
        return False

    # 被踢回登录页 = 没有会话
    login_path = urllib.parse.urlsplit(args.url).path
    if urllib.parse.urlsplit(v_url).path == login_path:
        return False

    return _verify_judge(args, v_status, v_url, v_body)


def check_admin(opener, args) -> bool:
    """用命中后的会话访问“只有管理员能看”的地址，判断这个账号有没有权限。

    认证通过不等于有权限：普通用户访问管理接口通常拿到 403。
    """
    url = resolve_url(args.url, getattr(args, "admin_url", "") or "")
    if not url:
        return False

    request = urllib.request.Request(
        url, headers=request_headers(args, "*/*")
    )
    try:
        with opener.open(request, timeout=args.timeout) as response:
            status = response.status
            body = response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        status = exc.code
        try:
            body = exc.read().decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            body = ""
    except (urllib.error.URLError, OSError):
        return False

    if status >= 400:
        return False
    if looks_blocked(status, body):
        return False

    spec = getattr(args, "admin_json", "") or ""
    if spec:
        return json_rule_match(body, spec) is True
    return True


# --------------------------------------------------------------------------
# 未授权检测：前端鉴权有没有真的落到服务端
# --------------------------------------------------------------------------
_LOGIN_PAGE_HINTS = (
    "请先登录",
    "请登录",
    "未登录",
    "需要登录",
    "登录后",
    "登录才能",
    "login required",
    "please log in",
    "please login",
    "sign in to continue",
    "unauthorized",
    "authentication required",
)


def _looks_like_login_response(body: str, final_url: str, requested_url: str) -> bool:
    """响应是不是“没登录、被挡回登录页”。

    未授权检测不能只看“HTTP 200 + 有内容”：受保护的页面经常也是 200，
    只是内容变成了登录页/“请先登录”，或者被 303 踢回 /login。
    """
    text = body.lower()
    if "<input" in text and (
        'type="password"' in text
        or "type='password'" in text
        or 'name="password"' in text
        or "name='password'" in text
    ):
        return True
    if any(hint in text for hint in _LOGIN_PAGE_HINTS):
        return True

    final = urllib.parse.urlsplit(final_url)
    requested = urllib.parse.urlsplit(requested_url)
    if final.path != requested.path:
        segments = {seg for seg in final.path.lower().split("/") if seg}
        if segments & {"login", "signin", "sign-in", "auth", "sso", "passport"}:
            return True
    return False


def check_unauth(
    url: str,
    user_agent: str,
    timeout: float = 5.0,
    spec: str = "",
    insecure: bool = False,
    headers: dict[str, str] | None = None,
) -> dict:
    """用一个全新的、完全不带 Cookie 的会话访问 url，看它是不是直接把数据给了出来。

    前端鉴权（登录态只存在 localStorage、服务端只返回 code=0）的站点，
    真正的漏洞点往往不在登录接口，而在“登录后才有”的那些数据接口：
    它们根本没有校验会话，谁访问都返回数据。
    """
    opener = build_opener(None, insecure)
    http_headers = {"User-Agent": user_agent, "Accept": "*/*"}
    http_headers.update(headers or {})
    request = urllib.request.Request(url, headers=http_headers)
    try:
        with opener.open(request, timeout=timeout) as response:
            status = response.status
            final_url = response.geturl()
            body = response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        status = exc.code
        final_url = exc.geturl()
        try:
            body = exc.read().decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            body = ""

    data = _json_load(body)
    matched = json_rule_match(body, spec) if spec else None
    code = None
    count = None
    if isinstance(data, dict):
        code = data.get("code")
        payload = data.get("data")
        if isinstance(payload, list):
            count = len(payload)

    # 受保护的特征：401/403、JSON 里 code=401/403、或者内容就是登录页
    protected = status in (401, 403)
    if not protected and code is not None and str(code).strip() in ("401", "403"):
        protected = True
    if not protected and _looks_like_login_response(body, final_url, url):
        protected = True

    return {
        "url": final_url,
        "requested_url": url,
        "redirected": final_url.rstrip("/") != url.rstrip("/"),
        "protected": protected,
        "status": status,
        "length": len(body),
        "code": code,
        "count": count,
        "matched": matched,
        "body": body,
    }


def unauth_lines(args) -> list[tuple[str, str]]:
    """未授权检测的输出行，格式与 diagnose 一致，命令行和界面都能直接用。"""
    target = resolve_url(args.url, getattr(args, "unauth_url", "") or "")
    if not target:
        return []

    spec = getattr(args, "unauth_json", "") or ""
    out: list[tuple[str, str]] = [
        ("info", f"[*] 未授权检测：{target}（不带任何 Cookie、不带口令）")
    ]

    try:
        info = check_unauth(
            target,
            args.user_agent,
            args.timeout,
            spec,
            bool(getattr(args, "insecure", False)),
            getattr(args, "headers", None),
        )
    except Exception as exc:  # noqa: BLE001 - 检测失败不应中断整个流程
        out.append(("warn", f"[!] 未授权检测没做成：{exc}"))
        return out

    detail = f"HTTP {info['status']}，{info['length']} 字节"
    if info["redirected"]:
        detail += f"，被重定向到 {info['url']}"
    if info["code"] is not None:
        detail += f"，code={info['code']}"
    if info["count"] is not None:
        detail += f"，返回 {info['count']} 条记录"
    out.append(("info", f"    响应：{detail}"))

    blocked = looks_blocked(info["status"], info["body"])
    if spec:
        # 给了判据就以判据为准
        allowed = info["matched"] is True
    else:
        allowed = (
            info["status"] < 400
            and bool(info["body"].strip())
            and not info["protected"]
        )

    if allowed and not blocked:
        out.append(("warn", "[!] 未授权访问成功：没有任何凭据也拿到了数据。"))
        out.append(
            (
                "warn",
                "[!] 结论：这个接口没有服务端鉴权。前端只凭 code=0 判断登录态的话，"
                "等于没有鉴权：\n"
                "    不用爆破口令、不用后台账号，直接访问这个地址就能拿到数据；\n"
                "    反过来，就算爆破出正确口令，拿到的也只是前端写的一个标记。",
            )
        )
    elif blocked:
        out.append(
            ("ok", "[+] 该地址返回的是限流/验证码/拒绝页面，暂时没被直接读走。")
        )
    elif info["protected"]:
        out.append(
            (
                "ok",
                "[+] 该地址要求登录态：未登录请求被 401/403 或登录页挡回去了，"
                "未授权检测没被绕过。",
            )
        )
        if not spec:
            out.append(
                ("info", "[*] 想更精确的话，用 --unauth-json code=0 这类字段判据。")
            )
    else:
        out.append(
            ("ok", "[+] 该地址要求登录态（或没有直接返回数据），前端鉴权这一侧没被绕过。")
        )
        if not spec:
            out.append(
                ("info", "[*] 想精确判断的话，用 --unauth-json code=0 这类字段判据。")
            )
    return out


def is_success(args, status: int, final_url: str, body: str) -> bool:
    judge = _basic_judge(args, status, final_url, body)
    if judge is False:
        return False

    opener = getattr(args, "opener", None)
    if getattr(args, "verify_url", "") and opener is not None:
        # 配了成功 URL 就以它的结果为准：
        # 登录接口本身什么都不返回也没关系，只要登录后那个地址能给出 JSON
        return verify_session(opener, args)

    if judge is True:
        return True
    return _redirect_left_login(args, status, final_url)


# --------------------------------------------------------------------------
# 接口体检：判断“这个地址到底是不是登录接口”
# --------------------------------------------------------------------------
_JSONP_RE = re.compile(r"^\s*[A-Za-z_$][\w$.]*\s*\(\s*[\{\[]")

_FAILURE_HINTS = (
    "密码错误",
    "口令错误",
    "用户名或密码",
    "登录失败",
    "认证失败",
    "验证失败",
    "未登录",
    "请先登录",
    "incorrect",
    "invalid",
    "unauthorized",
    "denied",
    "captcha",
    "验证码",
)


def _looks_like_jsonp(body: str) -> bool:
    return bool(_JSONP_RE.match(body[:400]))


def response_signature(status: int, final_url: str, body: str) -> str:
    raw = f"{status}|{final_url}|{body}".encode("utf-8", "replace")
    return hashlib.sha1(raw).hexdigest()


def diagnose(opener, args) -> list[tuple[str, str]]:
    """用几组明显错误的凭据探测目标，判断它是不是真的登录接口。

    返回 [(级别, 文本)]，级别为 "info" / "ok" / "warn"。
    注意：错误凭据的响应本来就可能完全相同，所以“完全一致”只能作为线索，
    不能单凭它断定接口不校验口令。
    """
    out: list[tuple[str, str]] = [
        ("info", f"[*] 体检目标：{args.url}（{args.method}）")
    ]

    # 顺手看一眼登录页上有没有隐藏字段（通常就是 CSRF token）
    page_body = _fetch_login_page(opener, args)

    if page_body:
        hidden = list_hidden_fields(page_body)
        if hidden:
            out.append(
                (
                    "info",
                    f"[*] 页面里的隐藏字段：{', '.join(hidden)}"
                    "（通常就是 CSRF token，填到 --csrf-field）",
                )
            )
        else:
            out.append(
                (
                    "info",
                    "[*] 页面里没有隐藏字段：这个登录接口多半不需要 CSRF，"
                    "CSRF 字段留空即可",
                )
            )

    probes = (
        ("不存在用户", f"__probe_{secrets.token_hex(3)}__", secrets.token_urlsafe(16)),
        ("空密码", "admin", ""),
        ("超长密码", "admin", "A" * 64),
    )

    records: list[dict] = []
    for label, user, password in probes:
        try:
            status, final_url, body, headers = attempt_detail(
                opener, args, user, password
            )
        except Exception as exc:  # noqa: BLE001 - 体检失败不应抛出
            out.append(("warn", f"[!] {label} 探测失败：{exc}"))
            continue

        ctype = ""
        cookie = False
        if headers is not None:
            ctype = (headers.get("Content-Type") or "").split(";")[0].strip()
            cookie = bool(headers.get("Set-Cookie"))
        digest = response_signature(status, final_url, body)[:10]
        records.append(
            {
                "status": status,
                "url": final_url,
                "sha": digest,
                "cookie": cookie,
                "ctype": ctype,
                "length": len(body),
                "body": body,
            }
        )
        out.append(
            (
                "info",
                f"    {label:<6} → HTTP {status}，{len(body)} 字节，sha1 {digest}，"
                f"Cookie {'有' if cookie else '无'}，类型 {ctype or '未知'}",
            )
        )

    if not records:
        out.append(("warn", "[!] 三组探测全部失败，无法体检：请确认地址和网络。"))
        return out

    same = len({(r["status"], r["url"], r["sha"]) for r in records}) == 1
    cookie_any = any(r["cookie"] for r in records)
    redirect_any = any(
        r["status"] in (301, 302, 303, 307, 308) or r["url"] != args.url
        for r in records
    )
    jsonp_any = any(_looks_like_jsonp(r["body"]) for r in records)
    html_any = any(
        "<input" in r["body"].lower() and "password" in r["body"].lower()
        for r in records
    )
    hint_any = any(
        any(hint in r["body"].lower() for hint in _FAILURE_HINTS) for r in records
    )

    if jsonp_any:
        out.append(
            (
                "warn",
                "[!] 响应是 JSONP 包裹（形如 jQuery123({...})），不是标准 JSON："
                "--success-json 会直接失效。\n"
                "    另外 JSONP 接口多半是“查询/状态”接口，不一定会校验口令。",
            )
        )
    if html_any and not redirect_any and not hint_any:
        out.append(
            (
                "warn",
                "[!] 返回的是带密码框的登录页 HTML，且里面没有任何失败提示："
                "你可能把“登录页面地址”当成了“登录接口地址”。\n"
                "    登录地址应填表单 action 指向的地址（通常是 POST /login、/signin 之类）。",
            )
        )

    if hint_any:
        out.append(
            ("ok", "[+] 响应里出现了失败提示（如“密码错误”），说明服务端确实在校验口令。")
        )
    elif same and not cookie_any and not redirect_any:
        out.append(
            (
                "warn",
                "[!] 三组风格完全不同的凭据，响应却完全一致，且没有下发 Cookie、"
                "没有跳转，也没有任何失败提示。\n"
                "    这通常意味着：该接口不校验口令（查询/状态类接口），或者它不是登录接口。\n"
                "    验证办法：用已知正确的口令手工发一次；如果响应依然完全一样，"
                "就说明它不校验口令。",
            )
        )
    elif cookie_any or redirect_any:
        out.append(("ok", "[+] 响应会下发 Cookie 或发生跳转，可以据此判断登录状态。"))
    else:
        out.append(("info", "[*] 响应有差异但没有会话票据，建议配合 --baseline 比对。"))

    if cookie_any:
        out.append(("info", "[*] 首选判据：--verify-url（带 Cookie 复验鉴权页）。"))
    elif any(r["ctype"] == "application/json" for r in records) and hint_any:
        out.append(
            (
                "warn",
                "[!] 登录接口只回 JSON、且不下发任何 Cookie：登录态大概率只存在前端"
                "（localStorage / 内存）里，也就是“前端鉴权”。\n"
                "    这种站点改掉响应里的 code 就能骗过页面。"
                "用 --unauth-url 指到登录后才能看的数据接口，验证它是不是真的不校验会话。",
            )
        )
    if any(r["ctype"] == "application/json" for r in records):
        out.append(
            (
                "info",
                "[*] 响应是 JSON：可以用 --success-json code=0 / "
                "--fail-json code=1001 这类字段判据。",
            )
        )
    elif jsonp_any:
        out.append(("info", "[*] 需要先剥掉 JSONP 外壳才能取到字段。"))
    if same:
        out.append(
            (
                "info",
                "[*] 提醒：错误凭据的响应本来就可能完全一致，"
                "“一致”不等于接口没校验口令，最终要靠正确口令或会话复验确认。",
            )
        )

    # 配了未授权检测地址就顺手跑一次：前端鉴权的站点，漏洞往往在数据接口上
    out.extend(unauth_lines(args))
    return out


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
    parser.add_argument("--users", help="用户名字典文件，每行一个（--diagnose 时可省略）")
    parser.add_argument("--passwords", help="密码字典文件，每行一个（--diagnose 时可省略）")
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
        "--csrf-required",
        action="store_true",
        help="要求页面必须有 CSRF 字段；找不到就报错，而不是自动改成不带 token",
    )
    parser.add_argument(
        "--captcha-url",
        help="验证码图片地址；不填就按“没有验证码”处理。支持 /captcha/image 这类相对路径",
    )
    parser.add_argument(
        "--captcha-field",
        default="captcha",
        help="验证码表单字段名，默认 captcha（没有验证码时不用管）",
    )
    parser.add_argument(
        "--captcha-cmd",
        help="识别验证码的外部命令，{image} 会替换成图片路径；识别结果打印到 stdout 第一行，"
        "例如 --captcha-cmd \"ddddocr_cli {image}\"",
    )
    parser.add_argument(
        "--captcha-manual",
        action="store_true",
        help="手动输入验证码（每试一组都会提示输入一次，适合验证流程/小字典）",
    )
    parser.add_argument(
        "--header",
        action="append",
        default=[],
        metavar="K: V",
        help="附加请求头，可重复，例如 --header \"X-Requested-With: XMLHttpRequest\"",
    )
    parser.add_argument(
        "--warmup-url",
        help="每次尝试前先 GET 的页面（通常是登录页），用来让服务端种上会话 Cookie；"
        "支持 /login 这类相对路径",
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
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="跳过 HTTPS 证书校验（等价 curl -k），用于自签名/内部 CA 的授权靶场；"
        "生产系统不要用，默认校验证书",
    )
    parser.add_argument(
        "--success-json",
        metavar="KEY=VALUE",
        help="响应 JSON 中该字段等于该值即成功，如 code=0；支持 a.b.c 路径",
    )
    parser.add_argument(
        "--fail-json",
        metavar="KEY=VALUE",
        help="响应 JSON 中该字段等于该值即失败，如 code=1001 / success=false；"
        "命中即判失败，优先于 --success-json；只填它时，JSON 里该字段值不同即视为成功",
    )
    parser.add_argument(
        "--no-fail-json-check",
        action="store_true",
        help="跳过“失败 JSON 字段”的随机凭据自检，按你填的 code 直接判定；"
        "允许任意 code，但填反了会把失败报成命中",
    )
    parser.add_argument(
        "--verify-url",
        help="成功 URL：登录后才会显示已登录的地址；填了它就以它的结果为准",
    )
    parser.add_argument(
        "--verify-json",
        metavar="KEY=VALUE",
        help="成功 URL 返回的 JSON 里该字段等于该值才算成功，如 code=0；优先于 --success-json",
    )
    parser.add_argument(
        "--verify-text",
        help="成功 URL 的响应里出现该文本才算成功（没填 --verify-json 时使用）",
    )
    parser.add_argument(
        "--baseline",
        dest="use_baseline",
        action="store_true",
        help="先用随机凭据采样一次失败页，与它完全相同的响应判为失败（压制假阳性）",
    )
    parser.add_argument(
        "--admin-url",
        help="权限检测地址：只有管理员能访问的页面/接口；命中后用它判断账号权限",
    )
    parser.add_argument(
        "--admin-json",
        metavar="KEY=VALUE",
        help="权限检测地址返回的 JSON 里该字段成立才算管理员，如 code=0",
    )
    parser.add_argument(
        "--unauth-url",
        help="未授权检测地址：登录后才能访问的接口；工具会不带任何 Cookie 访问一次，"
        "判断“前端鉴权”是不是形同虚设",
    )
    parser.add_argument(
        "--unauth-json",
        metavar="KEY=VALUE",
        help="未授权检测的判据，如 code=0；不填则只看它是否直接返回了内容",
    )
    parser.add_argument(
        "--diagnose",
        action="store_true",
        help="只做接口体检：用几组错误凭据探测目标，判断它是不是登录接口，然后退出",
    )
    args = parser.parse_args()

    extra: dict[str, str] = {}
    for item in args.extra:
        if "=" not in item:
            sys.exit(f"[!] --extra 需要 K=V 格式: {item!r}")
        key, value = item.split("=", 1)
        extra[key] = value
    args.extra = extra

    headers: dict[str, str] = {}
    for item in args.header:
        key, sep, value = item.partition(":")
        if not sep or not key.strip():
            sys.exit(f"[!] --header 需要 'K: V' 格式: {item!r}")
        headers[key.strip()] = value.strip()
    args.headers = headers

    check_target(args.url, args.allow_public)

    if args.insecure:
        print(
            "[!] 已跳过 HTTPS 证书校验（--insecure）：只用于你拥有或获授权的"
            "自签名/内部 CA 靶场，不要用于生产系统。",
            file=sys.stderr,
        )

    # 图片验证码：没有验证码就整块留空；填了图片地址就必须有识别方式
    if args.captcha_url:
        args.captcha_field = (args.captcha_field or "").strip() or "captcha"
        if not args.captcha_cmd and not args.captcha_manual:
            sys.exit(
                "[!] 填了 --captcha-url，但没有识别方式：\n"
                "    --captcha-cmd \"识别命令 {image}\" 指定外部识别命令，"
                "或者 --captcha-manual 手动输入。\n"
                "    如果这个站没有图片验证码，把 --captcha-url 留空即可。"
            )
        check_target(resolve_url(args.url, args.captcha_url), args.allow_public)
    else:
        if args.captcha_cmd or args.captcha_manual:
            print(
                "[!] 没有 --captcha-url，验证码相关参数会被忽略。", file=sys.stderr
            )
        args.captcha_field = ""

    jar = CookieJar()
    opener = build_opener(jar, bool(getattr(args, "insecure", False)))
    # 复验需要复用同一个 Cookie 容器
    args.opener = opener
    args.jar = jar
    args.baseline = None

    if args.diagnose:
        for _level, text in diagnose(opener, args):
            print(text)
        return

    if not args.users or not args.passwords:
        sys.exit("[!] 缺少 --users / --passwords（只有 --diagnose 模式可以省略）")

    users = read_list(args.users)
    passwords = read_list(args.passwords)
    if not users or not passwords:
        sys.exit("[!] 用户名或密码字典为空")

    if args.success_json:
        try:
            split_kv(args.success_json)
        except ValueError as exc:
            sys.exit(f"[!] --success-json 格式错误: {exc}")
    if args.fail_json:
        try:
            split_kv(args.fail_json)
        except ValueError as exc:
            sys.exit(f"[!] --fail-json 格式错误: {exc}")
    if args.verify_json:
        try:
            split_kv(args.verify_json)
        except ValueError as exc:
            sys.exit(f"[!] --verify-json 格式错误: {exc}")
        if not args.verify_url:
            sys.exit("[!] --verify-json 需要和 --verify-url 一起用")

    if args.admin_json:
        try:
            split_kv(args.admin_json)
        except ValueError as exc:
            sys.exit(f"[!] --admin-json 格式错误: {exc}")
        if not args.admin_url:
            print(
                "[!] 没有 --admin-url，--admin-json 会被忽略，本次不做权限判断。",
                file=sys.stderr,
            )
            args.admin_json = ""

    if args.unauth_json:
        try:
            split_kv(args.unauth_json)
        except ValueError as exc:
            sys.exit(f"[!] --unauth-json 格式错误: {exc}")
        if not args.unauth_url:
            print(
                "[!] 没有 --unauth-url，--unauth-json 会被忽略，本次不做未授权检测。",
                file=sys.stderr,
            )
            args.unauth_json = ""

    if args.unauth_url:
        check_target(resolve_url(args.url, args.unauth_url), args.allow_public)

    # 失败 JSON 字段方向敏感：默认先核对；--no-fail-json-check 时按填的值直接跑
    if args.fail_json:
        if args.no_fail_json_check:
            print("[*] 已跳过失败 JSON 字段自检，按你填的 code 直接判定。")
        else:
            ok, message = check_fail_json(opener, args)
            print(message, file=sys.stdout if ok else sys.stderr)
            if not ok:
                sys.exit(1)

    if args.use_baseline:
        print("[*] 正在采样失败页基线…", file=sys.stderr)
        args.baseline = probe_baseline(opener, args)
        if args.baseline is None:
            print("[!] 基线采样失败，本次不启用基线比对。", file=sys.stderr)

    print(f"[*] 目标: {args.url}")
    print(
        f"[*] 用户名 {len(users)} 个 × 密码 {len(passwords)} 个"
        f" = 最多 {len(users) * len(passwords)} 次尝试"
    )
    if args.csrf_field:
        print(f"[*] CSRF 字段: {args.csrf_field}（每次尝试前刷新 token）")
    if args.captcha_url:
        mode = "识别命令" if args.captcha_cmd else "手动输入"
        print(
            f"[*] 图片验证码: {resolve_url(args.url, args.captcha_url)}"
            f" → 字段 {args.captcha_field}（{mode}）"
        )
    if args.headers:
        print(f"[*] 附加请求头: {', '.join(args.headers)}")
    if args.warmup_url:
        print(f"[*] 预访问地址: {resolve_url(args.url, args.warmup_url)}")
    if args.success_json:
        print(f"[*] 成功 JSON 字段: {args.success_json}")
    if args.fail_json:
        print(f"[*] 失败 JSON 字段: {args.fail_json}")
    if args.verify_url:
        print(f"[*] 成功 URL: {resolve_url(args.url, args.verify_url)}")
        if args.verify_json:
            print(f"[*] 成功 URL 的 JSON 判据: {args.verify_json}")
        elif args.verify_text:
            print(f"[*] 成功 URL 的文本判据: {args.verify_text}")
    if args.baseline:
        print(f"[*] 失败页基线: {args.baseline['status']} / {args.baseline['length']} 字节")
    if args.admin_url:
        print(f"[*] 权限检测地址: {resolve_url(args.url, args.admin_url)}")
        if args.admin_json:
            print(f"[*] 管理员判据: {args.admin_json}")
    if args.unauth_url:
        print(f"[*] 未授权检测地址: {resolve_url(args.url, args.unauth_url)}")
        # 先做一次未授权检测：如果数据接口根本不校验登录态，爆破就没有意义
        for _level, text in unauth_lines(args):
            print(text)
    print()

    # 清空旧结果，避免上一次的命中混进来
    try:
        open(args.out, "w", encoding="utf-8").close()
    except OSError as exc:
        sys.exit(f"[!] 无法写入结果文件 {args.out}: {exc}")

    start = time.time()
    attempts = 0
    errors = 0
    found: list[tuple[str, str, bool]] = []
    signatures: set[str] = set()
    stop = False
    csrf_warned = False

    try:
        for username in users:
            if stop:
                break
            for password in passwords:
                attempts += 1
                # 每次尝试都用干净会话：否则上一组的成功登录会让同一个 sid
                # 一直带着“已登录”状态，后面的组合全被判成命中
                jar.clear()
                try:
                    status, final_url, body = attempt(opener, args, username, password)
                    errors = 0
                except CaptchaCancelled as exc:
                    print(f"[!] {exc}", file=sys.stderr)
                    stop = True
                    break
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

                if getattr(args, "csrf_downgraded", False) and not csrf_warned:
                    csrf_warned = True
                    print(
                        "[!] 页面里没有找到 CSRF 字段，已自动改为不带 CSRF 发送。\n"
                        "    很多接口本来就不需要 CSRF；如果你确定字段名没写错，"
                        "这是正常现象。",
                        file=sys.stderr,
                    )

                signatures.add(response_signature(status, final_url, body))

                if is_success(args, status, final_url, body):
                    is_admin = check_admin(opener, args)
                    found.append((username, password, is_admin))
                    tag = "  [管理员]" if is_admin else ""
                    print(f"[+] 命中: {username}:{password}  (HTTP {status}){tag}")
                    try:
                        with open(args.out, "a", encoding="utf-8") as f:
                            f.write(
                                f"{username}:{password}"
                                + ("  [admin]\n" if is_admin else "\n")
                            )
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
            admins = sum(1 for _u, _p, is_admin in found if is_admin)
            extra = f"，其中管理员 {admins} 组" if args.admin_url else ""
            print(f"[*] 有效组合 {len(found)} 组{extra}，已写入 {args.out}")
            sys.exit(0)
        print("[*] 未发现有效组合。")
        if attempts and len(signatures) == 1:
            print(
                "[!] 本次所有尝试的响应完全一致（状态码、最终 URL、正文都相同）。\n"
                "    如果你确信字典里包含正确口令，那这个接口很可能不校验口令，"
                "或者它根本不是登录接口。\n"
                "    可以先用 --diagnose 体检一次，确认它到底是不是登录接口。"
            )
        sys.exit(1)


if __name__ == "__main__":
    main()
