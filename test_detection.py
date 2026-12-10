#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
test_detection.py —— 本地靶场的判定逻辑回归测试。

覆盖四种“成功信号”：
  1. 传统 HTML 表单：响应正文出现“登录成功”
  2. JSON 接口：成功/失败都 200，只有 code 字段不同（成功 code=0、失败 code=1001）
  3. JS 弹窗：正文里没有“登录成功”，弹窗文案由前端拼出来
  4. 假阳性诱饵：永远返回 200 + 成功页外观，但从不下发会话

外加“失败 JSON 字段”（--fail-json）的判定：命中即失败（优先于成功判据），
字段值不同则反推成功；开跑前会用随机凭据核对这个字段，填反或对不上就直接拦下。
以及图片验证码（--captcha-url + --captcha-cmd / --captcha-manual）的取图、识别、
提交与“没验证码时不启用”的对照，和三条接口体检（--diagnose）的结论校验：
  5. 登录接口只回 code=0、不下发会话（/spa）
  6. 未授权检测（--unauth-url）：数据接口不校验登录态时应直接报警
  7. 未授权检测的反例：受保护接口应判为“要求登录态”

用法：
    python test_detection.py
全部通过返回 0，否则返回 1。
"""

from __future__ import annotations

import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import demo_server

ROOT = Path(__file__).resolve().parent
WORDLISTS = ROOT / "wordlists"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _start_server() -> tuple[demo_server.DemoServer, int]:
    port = _free_port()
    # 固定验证码，方便测试用例写一个“识别命令”直接回 4821
    server = demo_server.DemoServer(
        ("127.0.0.1", port), demo_server.Handler, captcha_code="4821"
    )
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, port


def _wait_ready(port: int, timeout: float = 10.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), 0.3):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"靶场端口 {port} 未就绪")


def run_case(
    port: int,
    name: str,
    url: str,
    extra: list[str],
    expect: int | str,
    note: str,
    must_contain: tuple[str, ...] = (),
    users: Path | None = None,
    passwords: Path | None = None,
) -> bool:
    work = ROOT / ".tmp" / "detection"
    work.mkdir(parents=True, exist_ok=True)
    out = work / "found.txt"
    if out.exists():
        out.unlink()
    cmd = [
        sys.executable,
        str(ROOT / "bruteforce.py"),
        "--url",
        url,
        "--users",
        str(users or (WORDLISTS / "users.txt")),
        "--passwords",
        str(passwords or (WORDLISTS / "passwords.txt")),
        "--out",
        str(out),
        "--quiet",
        *extra,
    ]
    result = subprocess.run(
        cmd,
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=180,
    )
    hits = 0
    if out.exists():
        hits = len([line for line in out.read_text(encoding="utf-8").splitlines() if line.strip()])

    if expect == "some":
        passed = hits >= 1
        expect_text = ">=1"
    else:
        passed = hits == expect
        expect_text = str(expect)

    missing = [item for item in must_contain if item not in result.stdout + result.stderr]
    if missing:
        passed = False

    status = "PASS" if passed else "FAIL"
    print(f"[{status}] {name}")
    print(f"        期望命中 {expect_text}，实际 {hits} · {note}")
    if missing:
        print(f"        输出里缺少: {missing}")
    if not passed:
        tail = "\n".join((result.stdout + result.stderr).splitlines()[-8:])
        print(f"        工具输出尾部:\n{tail}")
    return passed


def run_judge_case(
    name: str,
    body: str,
    kwargs: dict,
    expect: bool | None,
) -> bool:
    """直接调用 _basic_judge，检查失败 JSON 字段的优先关系与反推条件。"""
    from types import SimpleNamespace

    import bruteforce

    defaults = {
        "url": "http://example.invalid/login",
        "fail_json": "",
        "success_json": "",
        "success_text": "",
        "success_url": "",
        "fail_text": "",
        "baseline": None,
    }
    defaults.update(kwargs)
    args = SimpleNamespace(**defaults)
    got = bruteforce._basic_judge(args, 200, args.url, body)
    passed = got is expect

    status = "PASS" if passed else "FAIL"
    print(f"[{status}] {name}")
    print(f"        期望判定 {expect}，实际 {got}")
    return passed


def run_diagnose_case(
    port: int,
    name: str,
    url: str,
    csrf_field: str,
    must_contain: tuple[str, ...],
    must_not_contain: tuple[str, ...],
) -> bool:
    """直接调用 diagnose()，检查它的结论是否符合预期。"""
    from http.cookiejar import CookieJar
    from types import SimpleNamespace
    import urllib.request

    import bruteforce

    namespace = SimpleNamespace(
        url=url,
        method="POST",
        user_field="username",
        pass_field="password",
        csrf_field=csrf_field,
        csrf_url=url,
        extra={},
        user_agent=bruteforce.DEFAULT_UA,
        timeout=5.0,
        fail_text="",
        success_text="",
        success_url="",
        success_json="",
        verify_url="",
        baseline=None,
    )
    opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(CookieJar())
    )
    namespace.opener = opener

    lines = bruteforce.diagnose(opener, namespace)
    text = "\n".join(item for _level, item in lines)

    missing = [item for item in must_contain if item not in text]
    unexpected = [item for item in must_not_contain if item in text]
    passed = not missing and not unexpected

    status = "PASS" if passed else "FAIL"
    print(f"[{status}] {name}")
    if passed:
        print("        体检结论符合预期")
    else:
        if missing:
            print(f"        缺少预期结论: {missing}")
        if unexpected:
            print(f"        出现不该有的结论: {unexpected}")
        print("        体检输出:\\n" + text)
    return passed


def run_admin_case(
    port: int,
    name: str,
    url: str,
    extra: list[str],
    expect_hits: int,
    expect_admins: int,
    note: str = "",
) -> bool:
    """跑一次枚举，检查命中数与管理員标记数量。"""
    work = ROOT / ".tmp" / "detection"
    work.mkdir(parents=True, exist_ok=True)
    out = work / "found_admin.txt"
    if out.exists():
        out.unlink()
    cmd = [
        sys.executable,
        str(ROOT / "bruteforce.py"),
        "--url",
        url,
        "--users",
        str(WORDLISTS / "users.txt"),
        "--passwords",
        str(WORDLISTS / "passwords.txt"),
        "--out",
        str(out),
        "--quiet",
        *extra,
    ]
    subprocess.run(
        cmd,
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=180,
    )
    lines = (
        [line.strip() for line in out.read_text(encoding="utf-8").splitlines() if line.strip()]
        if out.exists()
        else []
    )
    hits = len(lines)
    admins = sum(1 for line in lines if line.endswith("[admin]"))
    passed = hits == expect_hits and admins == expect_admins
    status = "PASS" if passed else "FAIL"
    print(f"[{status}] {name}")
    print(f"        期望命中 {expect_hits} 组 / 管理员 {expect_admins} 组，"
          f"实际 {hits} 组 / 管理员 {admins} 组 · {note}")
    if not passed and lines:
        print("        结果文件:\n" + "\n".join(f"          {line}" for line in lines))
    return passed


def run_https_unit_case() -> bool:
    """--insecure 必须真的关闭证书校验，默认必须开启。"""
    import ssl
    import urllib.request

    import bruteforce

    insecure = bruteforce.make_ssl_context(True)
    normal = bruteforce.make_ssl_context(False)
    handlers = [
        h for h in bruteforce.build_opener(None, True).handlers
        if isinstance(h, urllib.request.HTTPSHandler)
    ]
    default_handlers = [
        h for h in bruteforce.build_opener().handlers
        if isinstance(h, urllib.request.HTTPSHandler)
    ]
    default_ctx = default_handlers[0]._context if default_handlers else None
    default_ok = default_ctx is None or default_ctx.verify_mode == ssl.CERT_REQUIRED
    passed = (
        insecure.verify_mode == ssl.CERT_NONE
        and insecure.check_hostname is False
        and normal.verify_mode == ssl.CERT_REQUIRED
        and normal.check_hostname is True
        and bool(handlers)
        and handlers[0]._context is not None
        and handlers[0]._context.verify_mode == ssl.CERT_NONE
        and default_ok
    )
    status = "PASS" if passed else "FAIL"
    print(f"[{status}] 单元：--insecure 关闭证书校验，默认开启校验")
    if not passed:
        print(
            f"        insecure={insecure.verify_mode}/{insecure.check_hostname}"
            f" normal={normal.verify_mode}/{normal.check_hostname}"
            f" handlers={handlers}"
        )
    return passed


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", line_buffering=True)
        except (AttributeError, ValueError):
            pass

    server, port = _start_server()
    base = f"http://127.0.0.1:{port}"
    try:
        _wait_ready(port)
        print(f"靶场已启动: {base}\n")

        # 验证码用例只需要小字典：验证码是固定的 4821，识别命令直接回这个值
        work = ROOT / ".tmp" / "detection"
        work.mkdir(parents=True, exist_ok=True)
        small_users = work / "users_captcha.txt"
        small_users.write_text("admin\n", encoding="utf-8")
        small_passwords = work / "passwords_captcha.txt"
        small_passwords.write_text("admin123\nwrongpass\n", encoding="utf-8")
        solver = work / "solve_captcha.py"
        solver.write_text("print('4821')\n", encoding="utf-8")
        wrong_solver = work / "solve_captcha_wrong.py"
        wrong_solver.write_text("print('0000')\n", encoding="utf-8")

        def solver_cmd(script: Path) -> str:
            return f'"{sys.executable}" "{script}" "{{image}}"'

        results = [
            run_https_unit_case(),
            run_case(
                port,
                "HTML 表单 + 失败标志文本",
                f"{base}/login",
                ["--fail-text", "用户名或密码错误", "--csrf-field", "csrf_token", "--all"],
                "some",
                "最经典的判据，26 次尝试应命中 4 组",
            ),
            run_case(
                port,
                "商城后台风格：没带 AJAX 头应 0 命中",
                f"{base}/store/passport/login",
                [
                    "--user-field", "User[user_name]",
                    "--pass-field", "User[password]",
                    "--success-json", "code=1",
                    "--fail-json", "code=0",
                    "--warmup-url", f"{base}/store",
                    "--all",
                ],
                0,
                "接口要求 X-Requested-With: XMLHttpRequest，不带就回 code=0",
                users=small_users,
                passwords=small_passwords,
            ),
            run_case(
                port,
                "商城后台风格：只有 AJAX 头、没预访问会话应 0 命中",
                f"{base}/store/passport/login",
                [
                    "--user-field", "User[user_name]",
                    "--pass-field", "User[password]",
                    "--success-json", "code=1",
                    "--fail-json", "code=0",
                    "--header", "X-Requested-With: XMLHttpRequest",
                    "--all",
                ],
                0,
                "没先 GET /store 就没有会话 Cookie，接口回“会话已过期”",
                users=small_users,
                passwords=small_passwords,
            ),
            run_case(
                port,
                "商城后台风格：AJAX 头 + 预访问 + 嵌套字段应命中",
                f"{base}/store/passport/login",
                [
                    "--user-field", "User[user_name]",
                    "--pass-field", "User[password]",
                    "--success-json", "code=1",
                    "--fail-json", "code=0",
                    "--header", "X-Requested-With: XMLHttpRequest",
                    "--warmup-url", f"{base}/store",
                    "--all",
                ],
                1,
                "三件事都配齐后，admin/admin123 应命中",
                must_contain=("附加请求头", "预访问地址"),
                users=small_users,
                passwords=small_passwords,
            ),
            run_case(
                port,
                "图片验证码：不填验证码，有验证码的站点应 0 命中",
                f"{base}/captcha/login",
                ["--fail-text", "用户名或密码错误"],
                0,
                "验证码是可选配置；不配时该站会回“验证码错误”，不能误报命中",
                users=small_users,
                passwords=small_passwords,
            ),
            run_case(
                port,
                "图片验证码：识别命令自动识别后登录",
                f"{base}/captcha/login",
                [
                    "--captcha-url",
                    f"{base}/captcha/image",
                    "--captcha-field",
                    "captcha",
                    "--captcha-cmd",
                    solver_cmd(solver),
                    "--fail-text",
                    "用户名或密码错误",
                    "--all",
                ],
                1,
                "每次先取图 → 命令识别 → 带 captcha 字段提交；admin/admin123 命中",
                must_contain=("图片验证码",),
                users=small_users,
                passwords=small_passwords,
            ),
            run_case(
                port,
                "图片验证码：识别错时按失败继续（0 命中）",
                f"{base}/captcha/login",
                [
                    "--captcha-url",
                    f"{base}/captcha/image",
                    "--captcha-cmd",
                    solver_cmd(wrong_solver),
                    "--fail-text",
                    "用户名或密码错误",
                    "--all",
                ],
                0,
                "识别错 → 服务端回“验证码错误”，当作失败继续，不误报",
                users=small_users,
                passwords=small_passwords,
            ),
            run_case(
                port,
                "图片验证码：填了图片地址但没填识别方式应报错",
                f"{base}/captcha/login",
                [
                    "--captcha-url",
                    f"{base}/captcha/image",
                    "--fail-text",
                    "用户名或密码错误",
                ],
                0,
                "必须二选一：--captcha-cmd 或 --captcha-manual",
                must_contain=("没有识别方式",),
                users=small_users,
                passwords=small_passwords,
            ),
            run_case(
                port,
                "JSON 接口 + success-json + 会话复验",
                f"{base}/api/login",
                ["--success-json", "code=0", "--verify-url", f"{base}/api/me", "--all"],
                "some",
                "成功/失败都 200，只有 code 不同",
            ),
            run_case(
                port,
                "JSON 接口 + 失败 JSON 字段（只填失败判据）",
                f"{base}/api/login",
                ["--fail-json", "code=1001", "--all"],
                4,
                "命中 code=1001 判失败；成功响应字段值不同 → 反推成功",
                must_contain=("失败 JSON 字段已核对",),
            ),
            run_case(
                port,
                "把成功文案填进失败 JSON 字段应被拦下",
                f"{base}/api/login",
                ["--fail-json", "msg=登录成功", "--all"],
                0,
                "自检发现该字段对不上真实失败响应，直接停下而不是全员误报",
                must_contain=("填反了",),
            ),
            run_case(
                port,
                "失败 JSON 字段与真实失败值冲突应被拦下",
                f"{base}/api/login",
                ["--success-json", "code=0", "--fail-json", "code=0", "--all"],
                0,
                "code=0 是成功值，和随机凭据的 code=1001 对不上，判定为填反",
                must_contain=("填反了",),
            ),
            run_case(
                port,
                "跳过失败 JSON 字段自检后，按填的 code 直接跑",
                f"{base}/api/login",
                ["--fail-json", "code=0", "--no-fail-json-check", "--all"],
                1,
                "允许任意 code：失败响应 code=1001 不再命中，会被反推成成功（1 组误报）",
                must_contain=("已跳过失败 JSON 字段自检",),
                users=small_users,
                passwords=small_passwords,
            ),
            run_case(
                port,
                "失败 JSON 字段对非 JSON 响应不生效",
                f"{base}/decoy/login",
                ["--fail-json", "code=1001"],
                0,
                "诱饵页返回 HTML，没法核对失败 JSON 字段，应停下并提示改用其它判据",
                must_contain=("没法用",),
            ),
            run_judge_case(
                "单元：失败 JSON 命中时压过成功标志文本",
                '{"code":1001,"msg":"登录成功"}',
                {"fail_json": "code=1001", "success_text": "登录成功"},
                False,
            ),
            run_judge_case(
                "单元：失败 JSON 字段不存在时不下结论",
                '{"ok":true}',
                {"fail_json": "code=1001"},
                None,
            ),
            run_judge_case(
                "单元：失败 JSON 未命中且无其它判据时反推成功",
                '{"code":0}',
                {"fail_json": "code=1001"},
                True,
            ),
            run_case(
                port,
                "JSON 接口仅靠文本（应当失败）",
                f"{base}/api/login",
                ["--success-text", "登录成功"],
                0,
                "正文里没有“登录成功”，文本判据彻底失效",
            ),
            run_case(
                port,
                "诱饵页仅靠文本（会误报）",
                f"{base}/decoy/login",
                ["--success-text", "登录成功"],
                1,
                "故意演示：200 + 成功页外观 → 文本判据必然误报",
            ),
            run_case(
                port,
                "诱饵页 + 会话复验（应压住误报）",
                f"{base}/decoy/login",
                ["--success-text", "登录成功", "--verify-url", f"{base}/welcome"],
                0,
                "复验被踢回登录页，判定没有会话",
            ),
            run_case(
                port,
                "诱饵页 + 基线比对（应压住误报）",
                f"{base}/decoy/login",
                ["--fail-text", "用户名或密码错误", "--baseline"],
                0,
                "候选响应与失败基线字节级相同",
            ),
            run_diagnose_case(
                port,
                "体检：JSON 接口应判定为“在校验口令”",
                f"{base}/api/login",
                "",
                ("确实在校验口令", "application/json"),
                ("不校验口令",),
            ),
            run_diagnose_case(
                port,
                "体检：诱饵页应判定为“不校验口令”",
                f"{base}/decoy/login",
                "",
                ("不校验口令",),
                ("确实在校验口令",),
            ),
            run_diagnose_case(
                port,
                "体检：表单登录页不应被误判为“不是登录接口”",
                f"{base}/login",
                "csrf_token",
                ("确实在校验口令",),
                ("当成了“登录接口地址”",),
            ),
            run_case(
                port,
                "登录接口只回 HTML，靠成功 URL 的 JSON 判定",
                f"{base}/login",
                [
                    "--csrf-field",
                    "csrf_token",
                    "--verify-url",
                    f"{base}/api/me",
                    "--verify-json",
                    "code=0",
                    "--all",
                ],
                "some",
                "登录响应没有任何判据，全靠 /api/me 的 code 决定",
            ),
            run_case(
                port,
                "成功 URL 的 JSON 判据不成立（应为 0 命中）",
                f"{base}/login",
                [
                    "--csrf-field",
                    "csrf_token",
                    "--verify-url",
                    f"{base}/api/me",
                    "--verify-json",
                    "code=999",
                ],
                0,
                "JSON 对不上就不算命中，证明判据真的生效",
            ),
            run_case(
                port,
                "诱饵页 + 成功 URL 的 JSON（应压住误报）",
                f"{base}/decoy/login",
                ["--verify-url", f"{base}/api/me", "--verify-json", "code=0"],
                0,
                "诱饵页从不建会话，/api/me 必然返回 code=401",
            ),
            run_admin_case(
                port,
                "权限识别：命中后标出管理员账号",
                f"{base}/login",
                [
                    "--csrf-field",
                    "csrf_token",
                    "--fail-text",
                    "用户名或密码错误",
                    "--admin-url",
                    f"{base}/api/admin/users",
                    "--admin-json",
                    "code=0",
                    "--all",
                ],
                4,
                2,
                "admin、alice 是管理员，bob、test 不是",
            ),
            run_admin_case(
                port,
                "权限识别：不填检测地址时不打标记",
                f"{base}/login",
                [
                    "--csrf-field",
                    "csrf_token",
                    "--fail-text",
                    "用户名或密码错误",
                    "--all",
                ],
                4,
                0,
                "没有 --admin-url 时全部按“普通”处理",
            ),
            run_case(
                port,
                "无 CSRF 的接口：配了 CSRF 字段也能自动降级跑通",
                f"{base}/api/login",
                [
                    "--csrf-field",
                    "csrf_token",
                    "--success-json",
                    "code=0",
                    "--all",
                ],
                4,
                "接口没有 csrf_token，工具应自动改成不带 token 继续",
            ),
            run_case(
                port,
                "无 CSRF 的接口：--csrf-required 应拒绝运行",
                f"{base}/api/login",
                [
                    "--csrf-field",
                    "csrf_token",
                    "--csrf-required",
                    "--success-json",
                    "code=0",
                    "--max-errors",
                    "2",
                ],
                0,
                "强制要求 CSRF 时找不到字段就报错停止",
            ),
            run_diagnose_case(
                port,
                "体检：无 CSRF 的接口应报告“没有隐藏字段”",
                f"{base}/api/login",
                "",
                ("没有隐藏字段",),
                ("通常就是 CSRF token",),
            ),
            run_diagnose_case(
                port,
                "体检：有 CSRF 页面应列出隐藏字段",
                f"{base}/login",
                "csrf_token",
                ("csrf_token",),
                ("没有隐藏字段",),
            ),
            run_case(
                port,
                "复验/权限地址支持相对路径",
                f"{base}/login",
                [
                    "--csrf-field",
                    "csrf_token",
                    "--fail-text",
                    "用户名或密码错误",
                    "--verify-url",
                    "/api/me",
                    "--verify-json",
                    "code=0",
                    "--admin-url",
                    "/api/admin/users",
                    "--admin-json",
                    "code=0",
                    "--all",
                ],
                4,
                "/api/me、/api/admin/users 应自动补成完整 URL",
            ),
            run_case(
                port,
                "前端鉴权：登录接口只回 code=0，不下发任何会话",
                f"{base}/spa/api/login",
                ["--success-json", "code=0", "--all"],
                "some",
                "服务端不建会话，正确口令仍应命中 4 组",
            ),
            run_case(
                port,
                "前端鉴权：未授权检测应报出“不用口令也能读”",
                f"{base}/spa/api/login",
                [
                    "--success-json",
                    "code=0",
                    "--unauth-url",
                    f"{base}/spa/api/users",
                    "--unauth-json",
                    "code=0",
                ],
                "some",
                "数据接口不校验登录态，工具应在开跑前就告警",
                must_contain=("未授权访问成功", "返回 5 条记录"),
            ),
            run_case(
                port,
                "前端鉴权：未授权检测的反例（受保护接口）",
                f"{base}/spa/api/login",
                [
                    "--success-json",
                    "code=0",
                    "--unauth-url",
                    f"{base}/api/me",
                    "--unauth-json",
                    "code=0",
                ],
                "some",
                "/api/me 不带 Cookie 返回 code=401，不应报未授权",
                must_contain=("要求登录态",),
            ),
            run_case(
                port,
                "未授权检测：受保护的 HTML 页应判为“挡回去”",
                f"{base}/api/login",
                ["--fail-json", "code=1001", "--unauth-url", f"{base}/welcome"],
                "some",
                "/welcome 会被 303 踢回 /login，不能当成“未授权访问成功”",
                must_contain=("挡回去",),
                users=small_users,
                passwords=small_passwords,
            ),
            run_case(
                port,
                "未授权检测：受保护的 JSON 接口（401）不填判据也不误报",
                f"{base}/api/login",
                ["--fail-json", "code=1001", "--unauth-url", f"{base}/api/me"],
                "some",
                "不带 Cookie 返回 code=401，应按“受保护”处理",
                must_contain=("挡回去",),
                users=small_users,
                passwords=small_passwords,
            ),
            run_case(
                port,
                "未授权检测：谁都能读的 JSON 接口（不填判据）仍要报漏洞",
                f"{base}/api/login",
                ["--fail-json", "code=1001", "--unauth-url", f"{base}/spa/api/users"],
                "some",
                "code=0 + data，不能被“登录页识别”误伤",
                must_contain=("未授权访问成功",),
                users=small_users,
                passwords=small_passwords,
            ),
            run_diagnose_case(
                port,
                "体检：前端鉴权接口应提示“不下发 Cookie”",
                f"{base}/spa/api/login",
                "",
                ("前端鉴权", "不下发任何 Cookie"),
                ("不校验口令",),
            ),
        ]
    finally:
        server.shutdown()
        server.server_close()

    passed = sum(1 for item in results if item)
    print(f"\n{passed}/{len(results)} 通过")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
