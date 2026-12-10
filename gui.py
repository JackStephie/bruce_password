#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
gui.py —— 登录口令测试工具（图形界面，仅限授权测试）。

把 bruteforce.py 的枚举逻辑封装成 Windows 桌面程序：
  * 可填写登录地址、字段名、字典、成功/失败判定、CSRF 等
  * 后台线程执行，界面不卡死，可随时停止
  * 可选启动内置的本地演示靶场（demo_server.py），方便自测

只用于你自己的系统，或你拿到明确书面授权的系统。
"""

from __future__ import annotations

import ipaddress
import os
import queue
import socket
import ssl
import sys
import threading
import time
import urllib.parse
from http.cookiejar import CookieJar
from pathlib import Path
from types import SimpleNamespace

import tkinter as tk
from tkinter import filedialog, font as tkfont, messagebox, ttk

import bruteforce as core
import demo_server

APP_TITLE = "登录口令测试工具 · 授权测试"
DEFAULT_PORT = 8900
MAX_LOG_LINES = 3000


# --------------------------------------------------------------------------
# 路径 / 工具
# --------------------------------------------------------------------------
def app_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def resource_dir() -> Path:
    base = getattr(sys, "_MEIPASS", None)
    return Path(base) if base else Path(__file__).resolve().parent


def default_wordlist(name: str) -> Path:
    if getattr(sys, "frozen", False):
        return resource_dir() / "wordlists" / name
    return app_dir() / "wordlists" / name


def load_lines(path: str) -> list[str]:
    with open(path, encoding="utf-8-sig") as f:
        return [
            line.strip()
            for line in f
            if line.strip() and not line.lstrip().startswith("#")
        ]


def public_ips(host: str, port: int) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    ips = {ipaddress.ip_address(info[4][0]) for info in infos}
    return sorted((ip for ip in ips if ip.is_global), key=str)


def build_namespace(cfg: dict) -> SimpleNamespace:
    """把界面配置映射成 bruteforce.py 需要的那组参数。"""
    return SimpleNamespace(
        url=cfg["url"],
        method=cfg["method"],
        user_field=cfg["user_field"],
        pass_field=cfg["pass_field"],
        csrf_field=cfg["csrf_field"],
        csrf_url=cfg["csrf_url"] or cfg["url"],
        extra=cfg["extra"],
        headers=cfg.get("headers", {}),
        warmup_url=cfg.get("warmup_url", ""),
        user_agent=cfg["user_agent"],
        timeout=cfg["timeout"],
        captcha_url=cfg.get("captcha_url", ""),
        captcha_field=cfg.get("captcha_field", "captcha"),
        captcha_cmd=cfg.get("captcha_cmd", ""),
        captcha_manual=cfg.get("captcha_manual", False),
        insecure=cfg.get("insecure", False),
        fail_text=cfg["fail_text"],
        success_text=cfg["success_text"],
        success_url=cfg["success_url"],
        success_json=cfg.get("success_json", ""),
        fail_json=cfg.get("fail_json", ""),
        no_fail_json_check=cfg.get("no_fail_json_check", False),
        verify_url=cfg.get("verify_url", ""),
        verify_json=cfg.get("verify_json", ""),
        verify_text=cfg.get("verify_text", ""),
        admin_url=cfg.get("admin_url", ""),
        admin_json=cfg.get("admin_json", ""),
        unauth_url=cfg.get("unauth_url", ""),
        unauth_json=cfg.get("unauth_json", ""),
        baseline=None,
    )


# --------------------------------------------------------------------------
# 后台枚举
# --------------------------------------------------------------------------
class AttackRunner:
    """在后台线程里跑枚举，通过 emit(事件) 把进度交给界面。"""

    def __init__(
        self,
        config: dict,
        emit,
        stop_event: threading.Event,
        ask_captcha=None,
    ):
        self.config = config
        self.emit = emit
        self.stop_event = stop_event
        self.ask_captcha = ask_captcha

    def _done(self, attempts, total, found, elapsed, interrupted, out_error=False):
        self.emit(
            (
                "done",
                {
                    "attempts": attempts,
                    "total": total,
                    "found": len(found),
                    "admins": sum(1 for item in found if len(item) > 3 and item[3]),
                    "elapsed": elapsed,
                    "rate": attempts / elapsed if elapsed > 0 else 0.0,
                    "interrupted": interrupted,
                    "out_error": out_error,
                    "out_path": self.config["out_path"],
                },
            )
        )

    def run(self) -> None:
        cfg = self.config
        started = time.time()
        attempts = 0
        errors = 0
        found: list[tuple[str, str, int, bool]] = []
        signatures: set[str] = set()
        csrf_warned = False
        interrupted = False
        out_error = False
        total = 0

        try:
            users = load_lines(cfg["users_path"])
            passwords = load_lines(cfg["passwords_path"])
        except OSError as exc:
            self.emit(("log", "error", f"读取字典失败: {exc}"))
            self._done(0, 0, found, time.time() - started, False)
            return

        if not users or not passwords:
            self.emit(("log", "error", "用户名或密码字典为空"))
            self._done(0, 0, found, time.time() - started, False)
            return

        total = len(users) * len(passwords)
        self.emit(("started", total))

        try:
            with open(cfg["out_path"], "w", encoding="utf-8"):
                pass
        except OSError as exc:
            self.emit(("log", "error", f"无法写入结果文件: {exc}"))
            self._done(0, total, found, time.time() - started, False)
            return

        namespace = build_namespace(cfg)
        jar = CookieJar()
        opener = core.build_opener(jar, cfg.get("insecure", False))
        # 会话复验要复用同一个 Cookie 容器
        namespace.opener = opener
        # 手动输入验证码时，交给界面弹窗（在后台线程里阻塞等待）
        if self.ask_captcha and cfg.get("captcha_manual") and cfg.get("captcha_url"):
            namespace.captcha_ask = self.ask_captcha

        if cfg.get("baseline"):
            self.emit(("log", "info", "[*] 正在采样失败页基线…"))
            namespace.baseline = core.probe_baseline(opener, namespace)
            if namespace.baseline is None:
                self.emit(("log", "warn", "[!] 基线采样失败，本次不启用基线比对。"))
            else:
                self.emit(
                    (
                        "log",
                        "info",
                        f"[*] 失败页基线：HTTP {namespace.baseline['status']} / "
                        f"{namespace.baseline['length']} 字节",
                    )
                )

        # 先做一次未授权检测：如果数据接口根本不校验登录态，爆破就没有意义
        if getattr(namespace, "unauth_url", ""):
            for level, text in core.unauth_lines(namespace):
                self.emit(
                    ("log", "success" if level == "ok" else level, text)
                )

        log_every = 1 if total <= 500 else max(1, total // 500)
        progress_every = 1 if total <= 200 else max(1, total // 200)
        stop_all = False
        debug_path = Path(cfg["out_path"]).with_name("hits_debug.log")
        try:
            with open(debug_path, "w", encoding="utf-8"):
                pass
        except OSError:
            debug_path = None

        try:
            for username in users:
                if stop_all:
                    break
                for password in passwords:
                    if self.stop_event.is_set():
                        interrupted = True
                        stop_all = True
                        break

                    attempts += 1
                    # 每次尝试都用干净会话，避免上一次登录成功污染后续判定
                    jar.clear()
                    try:
                        status, final_url, body = core.attempt(
                            opener, namespace, username, password
                        )
                        errors = 0
                    except core.CaptchaCancelled:
                        self.emit(("log", "warn", "已取消验证码输入，停止测试。"))
                        interrupted = True
                        stop_all = True
                        break
                    except Exception as exc:  # noqa: BLE001 - 单次失败不终止整体
                        errors += 1
                        self.emit(
                            (
                                "log",
                                "error",
                                f"请求异常 ({errors}/{cfg['max_errors']}): {exc}",
                            )
                        )
                        if errors >= cfg["max_errors"]:
                            self.emit(("log", "error", "连续错误过多，已中止。"))
                            interrupted = True
                            stop_all = True
                            break
                        self.stop_event.wait(min(1.0, cfg["delay"] + 0.2))
                        continue

                    # 配了验证码时，“验证码错误”只说明这一张识别错了，继续下一组；
                    # 限流/锁定页面仍然直接停。
                    captcha_on = bool(
                        cfg.get("captcha_url") and cfg.get("captcha_field")
                    )
                    if core.looks_blocked(status, body) and not (
                        captcha_on and core.looks_captcha_error(status, body)
                    ):
                        self.emit(
                            (
                                "log",
                                "error",
                                f"检测到限流/验证码/锁定页面（HTTP {status}），"
                                "已停止，避免把异常页面误判为成功。",
                            )
                        )
                        interrupted = True
                        stop_all = True
                        break

                    ok = core.is_success(namespace, status, final_url, body)
                    signatures.add(core.response_signature(status, final_url, body))
                    if getattr(namespace, "csrf_downgraded", False) and not csrf_warned:
                        csrf_warned = True
                        self.emit(
                            (
                                "log",
                                "warn",
                                "[!] 页面里没有找到 CSRF 字段，已自动改为不带 CSRF 发送"
                                "（很多接口本来就不需要 CSRF）。",
                            )
                        )

                    if ok:
                        is_admin = core.check_admin(opener, namespace)
                        found.append((username, password, status, is_admin))
                        if debug_path is not None:
                            try:
                                with open(debug_path, "a", encoding="utf-8") as f:
                                    f.write(
                                        f"=== {username}:{password} ===\n"
                                        f"HTTP {status} {final_url}\n"
                                        f"权限: {'管理员' if is_admin else '普通'}\n"
                                        f"{body[:800]}\n\n"
                                    )
                            except OSError:
                                pass
                        self.emit(("found", username, password, status, is_admin))
                        try:
                            with open(cfg["out_path"], "a", encoding="utf-8") as f:
                                f.write(
                                    f"{username}:{password}"
                                    + ("  [admin]\n" if is_admin else "\n")
                                )
                        except OSError as exc:
                            if not out_error:
                                out_error = True
                                self.emit(("log", "error", f"写入结果失败: {exc}"))
                        if not cfg["all"]:
                            stop_all = True
                            self.emit(("progress", attempts, total))
                            break
                    elif attempts % log_every == 0 or attempts == total:
                        self.emit(("attempt", username, password, status, False))

                    if attempts % progress_every == 0 or attempts == total:
                        self.emit(("progress", attempts, total))

                    if not ok and cfg["delay"] > 0:
                        if self.stop_event.wait(cfg["delay"]):
                            interrupted = True
                            stop_all = True
                            break
        finally:
            if not found and attempts and len(signatures) == 1:
                self.emit(
                    (
                        "log",
                        "warn",
                        "[!] 本次所有尝试的响应完全一致（状态码、最终 URL、正文都相同）。"
                        "如果你确信字典里有正确口令，这个接口很可能不校验口令，"
                        "或者根本不是登录接口。可以点“诊断接口”确认。",
                    )
                )
            self._done(
                attempts,
                total,
                found,
                time.time() - started,
                interrupted,
                out_error,
            )


# --------------------------------------------------------------------------
# 本地演示靶场
# --------------------------------------------------------------------------
class DemoController:
    def __init__(self):
        self.server = None
        self.thread = None
        self.port = None

    def start(self, preferred: int = DEFAULT_PORT, captcha_code: str | None = None):
        """在 8900~8919 里找一个空闲端口启动靶场，返回 (port, error)。"""
        if self.server is not None:
            return self.port, None

        last_error = None
        for port in range(preferred, preferred + 20):
            try:
                server = demo_server.DemoServer(
                    ("127.0.0.1", port),
                    demo_server.Handler,
                    captcha_code=captcha_code,
                )
            except OSError as exc:
                last_error = exc
                continue
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            self.server, self.thread, self.port = server, thread, port
            return port, None
        return None, last_error

    def stop(self):
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
            if self.thread is not None:
                self.thread.join(timeout=2)
        self.server = None
        self.thread = None
        self.port = None


# --------------------------------------------------------------------------
# 可滚动容器（高级选项内容较高，避免被窗口裁掉）
# --------------------------------------------------------------------------
class ScrollableFrame(ttk.Frame):
    def __init__(self, parent):
        super().__init__(parent)
        background = ttk.Style().lookup("TFrame", "background") or "#f0f0f0"
        self.canvas = tk.Canvas(
            self, borderwidth=0, highlightthickness=0, background=background
        )
        self.scrollbar = ttk.Scrollbar(
            self, orient="vertical", command=self.canvas.yview
        )
        self.canvas.configure(yscrollcommand=self.scrollbar.set)
        self.inner = ttk.Frame(self.canvas)

        self._window = self.canvas.create_window((0, 0), window=self.inner, anchor="nw")
        self.canvas.pack(side="left", fill="both", expand=True)
        self.scrollbar.pack(side="right", fill="y")

        self.inner.bind("<Configure>", self._sync_scrollregion)
        self.canvas.bind("<Configure>", self._resize_inner)
        self.canvas.bind_all("<MouseWheel>", self._on_mousewheel)

    def _sync_scrollregion(self, _event=None):
        self.canvas.configure(scrollregion=self.canvas.bbox("all"))

    def _resize_inner(self, event):
        self.canvas.itemconfigure(self._window, width=event.width)

    def _on_mousewheel(self, event):
        # 只有鼠标在高级选项区域内时才滚动，避免影响其他页
        if not self.canvas.winfo_ismapped():
            return
        px, py = self.canvas.winfo_pointerxy()
        x0, y0 = self.canvas.winfo_rootx(), self.canvas.winfo_rooty()
        x1 = x0 + self.canvas.winfo_width()
        y1 = y0 + self.canvas.winfo_height()
        if not (x0 <= px <= x1 and y0 <= py <= y1):
            return
        widget = self.canvas.winfo_containing(px, py)
        if isinstance(widget, tk.Text):
            return
        self.canvas.yview_scroll(int(-event.delta / 120), "units")


# --------------------------------------------------------------------------
# 界面
# --------------------------------------------------------------------------
class App:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.queue: queue.Queue = queue.Queue()
        self.stop_event = threading.Event()
        self.worker: threading.Thread | None = None
        self.demo = DemoController()
        self.found_count = 0

        self._create_vars()
        self._setup_style()
        self._build_ui()
        self._refresh_counts()
        self.root.after(100, self._poll)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    # ---------- 变量 ----------
    def _create_vars(self):
        self.url_var = tk.StringVar()
        self.method_var = tk.StringVar(value="POST")
        self.user_field_var = tk.StringVar(value="username")
        self.pass_field_var = tk.StringVar(value="password")
        self.users_var = tk.StringVar(value=str(default_wordlist("users.txt")))
        self.passwords_var = tk.StringVar(value=str(default_wordlist("passwords.txt")))
        self.fail_text_var = tk.StringVar()
        self.success_text_var = tk.StringVar()
        self.success_url_var = tk.StringVar()
        self.success_json_var = tk.StringVar()
        self.fail_json_var = tk.StringVar()
        self.verify_url_var = tk.StringVar()
        self.verify_json_var = tk.StringVar()
        self.verify_text_var = tk.StringVar()
        self.admin_url_var = tk.StringVar()
        self.admin_json_var = tk.StringVar()
        self.unauth_url_var = tk.StringVar()
        self.unauth_json_var = tk.StringVar()
        self.baseline_var = tk.BooleanVar(value=False)
        self.no_fail_json_check_var = tk.BooleanVar(value=False)
        self.csrf_field_var = tk.StringVar()
        self.csrf_url_var = tk.StringVar()
        self.captcha_url_var = tk.StringVar()
        self.captcha_field_var = tk.StringVar(value="captcha")
        self.captcha_cmd_var = tk.StringVar()
        self.captcha_manual_var = tk.BooleanVar(value=False)
        self.user_agent_var = tk.StringVar(value=core.DEFAULT_UA)
        self.warmup_url_var = tk.StringVar()
        self.timeout_var = tk.StringVar(value="5")
        self.delay_var = tk.StringVar(value="0")
        self.max_errors_var = tk.StringVar(value="10")
        self.insecure_var = tk.BooleanVar(value=False)
        self.out_var = tk.StringVar(value=str(app_dir() / "found.txt"))
        self.all_var = tk.BooleanVar(value=True)
        self.public_var = tk.BooleanVar(value=False)
        self.auth_var = tk.BooleanVar(value=False)
        self.status_var = tk.StringVar(value="就绪")
        self.demo_status_var = tk.StringVar(value="靶场：未启动")

    # ---------- 样式 ----------
    def _setup_style(self):
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("TButton", padding=(10, 5))
        # 底部一排按钮多，稍微收紧一点，给靶场状态文字留出宽度
        style.configure("Footer.TButton", padding=(7, 4))
        style.configure("Footer.TMenubutton", padding=(7, 4))
        style.configure("Accent.TButton", font=("Microsoft YaHei UI", 10, "bold"), padding=(18, 8))
        style.configure("Title.TLabel", font=("Microsoft YaHei UI", 16, "bold"))
        style.configure("Warn.TLabel", foreground="#b42318", font=("Microsoft YaHei UI", 10))
        style.configure("Hint.TLabel", foreground="#667085", font=("Microsoft YaHei UI", 9))
        style.configure("Auth.TCheckbutton", foreground="#b42318")
        style.configure("TNotebook.Tab", padding=(16, 8))
        style.configure("Treeview", rowheight=24)

        try:
            default = tkfont.nametofont("TkDefaultFont")
            default.configure(family="Microsoft YaHei UI", size=10)
        except tk.TclError:
            pass

    # ---------- 布局 ----------
    def _build_ui(self):
        self.root.title(APP_TITLE)
        self.root.minsize(940, 680)

        width, height = 1020, 730
        self.root.update_idletasks()
        screen_w = self.root.winfo_screenwidth()
        x = max(0, (screen_w - width) // 2)
        self.root.geometry(f"{width}x{height}+{x}+10")

        header = ttk.Frame(self.root, padding=(16, 12, 16, 4))
        header.pack(fill="x")
        ttk.Label(header, text="登录口令测试工具", style="Title.TLabel").pack(side="left")
        ttk.Label(
            header,
            text="仅限自有或已获书面授权的系统",
            style="Warn.TLabel",
        ).pack(side="right", pady=(8, 0))

        self._build_footer()

        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill="both", expand=True, padx=14, pady=(4, 0))

        self.tab_basic = ttk.Frame(self.notebook, padding=(12, 8))
        self.tab_adv = ttk.Frame(self.notebook, padding=14)
        self.tab_run = ttk.Frame(self.notebook, padding=14)
        self.notebook.add(self.tab_basic, text="基本设置")
        self.notebook.add(self.tab_adv, text="高级选项")
        self.notebook.add(self.tab_run, text="运行日志")

        self._build_basic_tab()
        self._build_advanced_tab()
        self._build_run_tab()

    def _build_footer(self):
        footer = ttk.Frame(self.root, padding=(14, 6, 14, 12))
        footer.pack(side="bottom", fill="x")
        ttk.Separator(footer, orient="horizontal").pack(fill="x", pady=(0, 8))

        inner = ttk.Frame(footer)
        inner.pack(fill="x")
        # 左列吃掉多余宽度，右列保持自然宽度：
        # 这样窗口变窄时被压缩的是左侧，不会把“开始测试”挤成一条缝
        inner.columnconfigure(0, weight=1)

        left = ttk.Frame(inner)
        left.grid(row=0, column=0, sticky="w")

        self.demo_start_btn = ttk.Button(
            left, text="启动演示靶场", style="Footer.TButton", command=self.start_demo
        )
        self.demo_start_btn.pack(side="left")
        self.demo_stop_btn = ttk.Button(
            left,
            text="停止靶场",
            style="Footer.TButton",
            command=self.stop_demo,
            state="disabled",
        )
        self.demo_stop_btn.pack(side="left", padx=(6, 0))
        # 两个示例合成一个下拉菜单，省出宽度给右边的“开始测试”，
        # 免得分辨率或字体变化时把靶场状态文字挤没
        self.demo_menu_btn = ttk.Menubutton(
            left, text="示例 ▾", style="Footer.TMenubutton"
        )
        demo_menu = tk.Menu(self.demo_menu_btn, tearoff=False)
        demo_menu.add_command(
            label="JSON 接口（成功/失败都 200，只看 code）",
            command=self.load_json_demo,
        )
        demo_menu.add_command(
            label="前端鉴权（服务端不下发会话，只认 code=0）",
            command=self.load_spa_demo,
        )
        demo_menu.add_command(
            label="图片验证码（每次尝试先取图识别）",
            command=self.load_captcha_demo,
        )
        demo_menu.add_command(
            label="商城后台（嵌套字段 + AJAX 头 + 会话）",
            command=self.load_store_demo,
        )
        self.demo_menu_btn["menu"] = demo_menu
        self.demo_menu_btn.pack(side="left", padx=(6, 0))
        self.diagnose_btn = ttk.Button(
            left, text="诊断接口", style="Footer.TButton", command=self.run_diagnose
        )
        self.diagnose_btn.pack(side="left", padx=(6, 0))
        ttk.Label(left, textvariable=self.demo_status_var, style="Hint.TLabel").pack(
            side="left", padx=(10, 0)
        )

        right = ttk.Frame(inner)
        right.grid(row=0, column=1, sticky="e", padx=(10, 0))

        self.start_btn = ttk.Button(
            right, text="开始测试", style="Accent.TButton", command=self.start_attack
        )
        self.start_btn.pack(side="left")
        self.stop_btn = ttk.Button(
            right, text="停止", command=self.stop_attack, state="disabled"
        )
        self.stop_btn.pack(side="left", padx=(8, 0))

    def _build_basic_tab(self):
        # 授权确认固定在页签底部，不随内容滚动，避免被滚出视野
        self.auth_check = ttk.Checkbutton(
            self.tab_basic,
            text="我确认：只测试我拥有，或已获得明确书面授权的系统",
            variable=self.auth_var,
            style="Auth.TCheckbutton",
        )
        self.auth_check.pack(side="bottom", anchor="w", pady=(8, 2))

        # 基本设置内容随功能增加会超出窗口高度，套一层滚动容器避免被裁掉
        scroller = ScrollableFrame(self.tab_basic)
        scroller.pack(fill="both", expand=True)
        self.basic_scroller = scroller
        body = scroller.inner

        target = ttk.LabelFrame(body, text="目标", padding=10)
        target.pack(fill="x")
        target.columnconfigure(1, weight=1)
        target.columnconfigure(3, weight=1)

        ttk.Label(target, text="登录地址").grid(row=0, column=0, sticky="w", pady=4)
        ttk.Entry(target, textvariable=self.url_var).grid(
            row=0, column=1, columnspan=3, sticky="ew", padx=(8, 10), pady=4
        )
        ttk.Label(target, text="请求方式").grid(row=0, column=4, sticky="w", pady=4)
        ttk.Combobox(
            target,
            textvariable=self.method_var,
            values=("POST", "GET"),
            width=8,
            state="readonly",
        ).grid(row=0, column=5, sticky="w", padx=(8, 0), pady=4)
        ttk.Label(
            target,
            text="填完整的登录接口地址，例如 http://127.0.0.1:8900/login",
            style="Hint.TLabel",
        ).grid(row=1, column=1, columnspan=5, sticky="w", padx=(8, 0))

        ttk.Label(target, text="用户名字段").grid(row=2, column=0, sticky="w", pady=(10, 4))
        ttk.Entry(target, textvariable=self.user_field_var, width=18).grid(
            row=2, column=1, sticky="w", padx=(8, 10), pady=(10, 4)
        )
        ttk.Label(target, text="密码字段").grid(row=2, column=2, sticky="w", pady=(10, 4))
        ttk.Entry(target, textvariable=self.pass_field_var, width=18).grid(
            row=2, column=3, sticky="w", padx=(8, 10), pady=(10, 4)
        )
        ttk.Label(
            target,
            text="字段名以浏览器 F12 → Network → Form Data 为准",
            style="Hint.TLabel",
        ).grid(row=3, column=1, columnspan=5, sticky="w", padx=(8, 0))

        dicts = ttk.LabelFrame(body, text="字典", padding=10)
        dicts.pack(fill="x", pady=(6, 0))
        dicts.columnconfigure(1, weight=1)

        ttk.Label(dicts, text="用户名字典").grid(row=0, column=0, sticky="w", pady=4)
        ttk.Entry(dicts, textvariable=self.users_var).grid(
            row=0, column=1, sticky="ew", padx=8, pady=4
        )
        ttk.Button(dicts, text="浏览…", command=self.browse_users).grid(row=0, column=2)
        self.users_count = ttk.Label(dicts, text="", style="Hint.TLabel", width=8)
        self.users_count.grid(row=0, column=3, sticky="w", padx=(8, 0))

        ttk.Label(dicts, text="密码字典").grid(row=1, column=0, sticky="w", pady=4)
        ttk.Entry(dicts, textvariable=self.passwords_var).grid(
            row=1, column=1, sticky="ew", padx=8, pady=4
        )
        ttk.Button(dicts, text="浏览…", command=self.browse_passwords).grid(row=1, column=2)
        self.passwords_count = ttk.Label(dicts, text="", style="Hint.TLabel", width=8)
        self.passwords_count.grid(row=1, column=3, sticky="w", padx=(8, 0))

        detect = ttk.LabelFrame(body, text="成功 / 失败判断", padding=10)
        detect.pack(fill="x", pady=(6, 0))
        detect.columnconfigure(1, weight=1)
        detect.columnconfigure(3, weight=1)

        ttk.Label(detect, text="失败标志文本").grid(row=0, column=0, sticky="w", pady=4)
        ttk.Entry(detect, textvariable=self.fail_text_var).grid(
            row=0, column=1, sticky="ew", padx=(8, 12), pady=4
        )
        ttk.Label(detect, text="成功标志文本").grid(row=0, column=2, sticky="w", pady=4)
        ttk.Entry(detect, textvariable=self.success_text_var).grid(
            row=0, column=3, sticky="ew", padx=(8, 0), pady=4
        )
        ttk.Label(detect, text="成功 URL 包含").grid(row=1, column=0, sticky="w", pady=4)
        ttk.Entry(detect, textvariable=self.success_url_var).grid(
            row=1, column=1, columnspan=3, sticky="ew", padx=(8, 0), pady=4
        )

        ttk.Label(detect, text="成功 JSON 字段").grid(row=2, column=0, sticky="w", pady=2)
        ttk.Entry(detect, textvariable=self.success_json_var).grid(
            row=2, column=1, sticky="ew", padx=(8, 12), pady=2
        )
        ttk.Label(detect, text="失败 JSON 字段").grid(row=2, column=2, sticky="w", pady=2)
        ttk.Entry(detect, textvariable=self.fail_json_var).grid(
            row=2, column=3, sticky="ew", padx=(8, 0), pady=2
        )

        ttk.Label(detect, text="成功 URL（复验）").grid(row=3, column=0, sticky="w", pady=2)
        ttk.Entry(detect, textvariable=self.verify_url_var).grid(
            row=3, column=1, columnspan=3, sticky="ew", padx=(8, 0), pady=2
        )

        ttk.Label(detect, text="复验 JSON 字段").grid(row=4, column=0, sticky="w", pady=2)
        ttk.Entry(detect, textvariable=self.verify_json_var).grid(
            row=4, column=1, sticky="ew", padx=(8, 12), pady=2
        )
        ttk.Label(detect, text="复验文本").grid(row=4, column=2, sticky="w", pady=2)
        ttk.Entry(detect, textvariable=self.verify_text_var).grid(
            row=4, column=3, sticky="ew", padx=(8, 0), pady=2
        )

        ttk.Label(detect, text="管理员检测 URL").grid(row=5, column=0, sticky="w", pady=2)
        ttk.Entry(detect, textvariable=self.admin_url_var).grid(
            row=5, column=1, sticky="ew", padx=(8, 12), pady=2
        )
        ttk.Label(detect, text="管理员 JSON 字段").grid(row=5, column=2, sticky="w", pady=2)
        ttk.Entry(detect, textvariable=self.admin_json_var).grid(
            row=5, column=3, sticky="ew", padx=(8, 0), pady=2
        )

        ttk.Label(detect, text="未授权检测 URL").grid(row=6, column=0, sticky="w", pady=2)
        ttk.Entry(detect, textvariable=self.unauth_url_var).grid(
            row=6, column=1, sticky="ew", padx=(8, 12), pady=2
        )
        ttk.Label(detect, text="未授权 JSON 字段").grid(
            row=6, column=2, sticky="w", pady=2
        )
        ttk.Entry(detect, textvariable=self.unauth_json_var).grid(
            row=6, column=3, sticky="ew", padx=(8, 0), pady=2
        )

        ttk.Checkbutton(
            detect,
            text="命中后用随机凭据做基线比对（压制假阳性）",
            variable=self.baseline_var,
        ).grid(row=7, column=1, columnspan=3, sticky="w", padx=(8, 0), pady=(4, 0))
        ttk.Checkbutton(
            detect,
            text="跳过失败 JSON 字段自检（允许任意 code；填反了会把失败报成命中）",
            variable=self.no_fail_json_check_var,
        ).grid(row=8, column=1, columnspan=3, sticky="w", padx=(8, 0), pady=(2, 0))
        ttk.Label(
            detect,
            text=(
                "登录接口不返回 JSON 时：成功 URL 填登录后才会显示已登录的地址，"
                "复验 JSON 填 code=0。成功/失败 JSON 字段二选一即可；两个都填时先判失败。"
                "填了失败 JSON 字段会先用随机凭据核对；如果该站不同失败原因返回不同 code，"
                "可勾选“跳过失败 JSON 字段自检”。"
                "管理员检测 URL 填“只有管理员能看”的地址，命中后会标注权限。"
                "未授权检测 URL 填“登录后才能访问”的数据接口，"
                "不填就先跑一次：如果它直接返回 code=0，说明前端鉴权形同虚设。"
            ),
            style="Hint.TLabel",
            wraplength=760,
        ).grid(row=9, column=1, columnspan=3, sticky="w", padx=(8, 0))

    def _build_advanced_tab(self):
        scroller = ScrollableFrame(self.tab_adv)
        scroller.pack(fill="both", expand=True)
        self.advanced_scroller = scroller
        body = scroller.inner

        public_frame = ttk.LabelFrame(body, text="公网靶场", padding=12)
        public_frame.pack(fill="x")
        self.public_check = ttk.Checkbutton(
            public_frame,
            text="允许公网目标（仅限我拥有或已获书面授权的系统）",
            variable=self.public_var,
        )
        self.public_check.pack(anchor="w")
        ttk.Label(
            public_frame,
            text="默认只允许 127.0.0.1 / 内网地址；授权公网靶场才勾选。",
            style="Hint.TLabel",
        ).pack(anchor="w", padx=(22, 0))

        csrf = ttk.LabelFrame(body, text="CSRF（没有就留空）", padding=12)
        csrf.pack(fill="x", pady=(10, 0))
        csrf.columnconfigure(1, weight=1)
        csrf.columnconfigure(3, weight=1)

        ttk.Label(csrf, text="CSRF 字段").grid(row=0, column=0, sticky="w", pady=4)
        ttk.Entry(csrf, textvariable=self.csrf_field_var).grid(
            row=0, column=1, sticky="ew", padx=(8, 12), pady=4
        )
        ttk.Label(csrf, text="CSRF 页面").grid(row=0, column=2, sticky="w", pady=4)
        ttk.Entry(csrf, textvariable=self.csrf_url_var).grid(
            row=0, column=3, sticky="ew", padx=(8, 0), pady=4
        )
        ttk.Label(
            csrf,
            text="例：csrf_token。登录页与登录接口不同地址时，CSRF 页面填带表单的那个地址。",
            style="Hint.TLabel",
        ).grid(row=1, column=1, columnspan=3, sticky="w", padx=(8, 0))

        captcha = ttk.LabelFrame(body, text="图片验证码（没有就整块留空）", padding=12)
        captcha.pack(fill="x", pady=(10, 0))
        captcha.columnconfigure(1, weight=1)
        captcha.columnconfigure(3, weight=1)

        ttk.Label(captcha, text="图片地址").grid(row=0, column=0, sticky="w", pady=4)
        ttk.Entry(captcha, textvariable=self.captcha_url_var).grid(
            row=0, column=1, sticky="ew", padx=(8, 12), pady=4
        )
        ttk.Label(captcha, text="字段名").grid(row=0, column=2, sticky="w", pady=4)
        ttk.Entry(captcha, textvariable=self.captcha_field_var, width=14).grid(
            row=0, column=3, sticky="w", padx=(8, 0), pady=4
        )

        ttk.Label(captcha, text="识别命令").grid(row=1, column=0, sticky="w", pady=4)
        ttk.Entry(captcha, textvariable=self.captcha_cmd_var).grid(
            row=1, column=1, columnspan=3, sticky="ew", padx=(8, 0), pady=4
        )
        ttk.Checkbutton(
            captcha,
            text="手动输入（每试一组弹一次，建议只配小字典）",
            variable=self.captcha_manual_var,
        ).grid(row=2, column=1, columnspan=3, sticky="w", padx=(8, 0))
        ttk.Label(
            captcha,
            text=(
                "填了图片地址就必须在“识别命令”和“手动输入”里二选一：命令里用 {image} "
                "表示图片路径，识别结果打印到 stdout 第一行（例如 ddddocr 的 CLI 包装）。"
                "没有验证码的站点把这一块留空即可。"
            ),
            style="Hint.TLabel",
            wraplength=760,
        ).grid(row=3, column=1, columnspan=3, sticky="w", padx=(8, 0))

        extra_frame = ttk.LabelFrame(body, text="附加表单字段", padding=12)
        extra_frame.pack(fill="x", pady=(10, 0))
        ttk.Label(
            extra_frame,
            text="每行一个 K=V，例如 submit=登录；不需要就留空。",
            style="Hint.TLabel",
        ).pack(anchor="w")
        self.extra_text = tk.Text(extra_frame, height=4, wrap="none", font=("Consolas", 9))
        self.extra_text.pack(fill="x", pady=(6, 0))

        http_frame = ttk.LabelFrame(body, text="请求参数", padding=12)
        http_frame.pack(fill="x", pady=(10, 0))
        http_frame.columnconfigure(1, weight=1)

        ttk.Label(http_frame, text="User-Agent").grid(row=0, column=0, sticky="w", pady=4)
        ttk.Entry(http_frame, textvariable=self.user_agent_var).grid(
            row=0, column=1, columnspan=5, sticky="ew", padx=(8, 0), pady=4
        )

        ttk.Label(http_frame, text="超时（秒）").grid(row=1, column=0, sticky="w", pady=4)
        ttk.Spinbox(
            http_frame, from_=1, to=120, textvariable=self.timeout_var, width=8
        ).grid(row=1, column=1, sticky="w", padx=(8, 20), pady=4)
        ttk.Label(http_frame, text="间隔（秒）").grid(row=1, column=2, sticky="w", pady=4)
        ttk.Spinbox(
            http_frame, from_=0, to=60, increment=0.1, textvariable=self.delay_var, width=8
        ).grid(row=1, column=3, sticky="w", padx=(8, 20), pady=4)
        ttk.Label(http_frame, text="最大连续错误").grid(row=1, column=4, sticky="w", pady=4)
        ttk.Spinbox(
            http_frame, from_=1, to=1000, textvariable=self.max_errors_var, width=8
        ).grid(row=1, column=5, sticky="w", padx=(8, 0), pady=4)

        ttk.Label(http_frame, text="预访问地址").grid(row=2, column=0, sticky="w", pady=4)
        ttk.Entry(http_frame, textvariable=self.warmup_url_var).grid(
            row=2, column=1, columnspan=5, sticky="ew", padx=(8, 0), pady=4
        )
        ttk.Label(
            http_frame,
            text="每次尝试前先 GET 这个页面（一般是登录页），用来拿会话 Cookie；不需要就留空。",
            style="Hint.TLabel",
        ).grid(row=3, column=1, columnspan=5, sticky="w", padx=(8, 0))

        ttk.Checkbutton(
            http_frame,
            text="跳过 HTTPS 证书校验（--insecure，仅限自签名/内部 CA 的授权靶场）",
            variable=self.insecure_var,
        ).grid(row=4, column=1, columnspan=5, sticky="w", padx=(8, 0), pady=(6, 0))
        ttk.Label(
            http_frame,
            text="默认校验证书；只在证书和域名对不上、又是你自己靶场时才勾选。",
            style="Hint.TLabel",
        ).grid(row=5, column=1, columnspan=5, sticky="w", padx=(8, 0))

        headers_frame = ttk.LabelFrame(body, text="附加请求头（可选）", padding=12)
        headers_frame.pack(fill="x", pady=(10, 0))
        ttk.Label(
            headers_frame,
            text="每行一个 K: V，例如 X-Requested-With: XMLHttpRequest；不需要就留空。",
            style="Hint.TLabel",
        ).pack(anchor="w")
        self.headers_text = tk.Text(
            headers_frame, height=3, wrap="none", font=("Consolas", 9)
        )
        self.headers_text.pack(fill="x", pady=(6, 0))

        options = ttk.LabelFrame(body, text="其他选项", padding=12)
        options.pack(fill="x", pady=(10, 0))
        ttk.Label(
            options,
            text="“找到后继续”开关在“运行日志”页顶部；默认开启，会列出所有有效组合。",
            style="Hint.TLabel",
        ).pack(anchor="w")

        out_frame = ttk.LabelFrame(body, text="结果文件", padding=12)
        out_frame.pack(fill="x", pady=(10, 4))
        out_frame.columnconfigure(1, weight=1)
        ttk.Label(out_frame, text="保存到").grid(row=0, column=0, sticky="w")
        ttk.Entry(out_frame, textvariable=self.out_var).grid(
            row=0, column=1, sticky="ew", padx=8
        )
        ttk.Button(out_frame, text="浏览…", command=self.browse_output).grid(row=0, column=2)

    def _build_run_tab(self):
        top = ttk.Frame(self.tab_run)
        top.pack(fill="x")
        self.progress = ttk.Progressbar(top, mode="determinate")
        self.progress.pack(fill="x")
        row = ttk.Frame(top)
        row.pack(fill="x", pady=(6, 0))
        ttk.Label(row, textvariable=self.status_var).pack(side="left")
        ttk.Button(row, text="清空日志", command=self.clear_log).pack(side="right")
        self.all_check = ttk.Checkbutton(
            row, text="找到后继续（列出全部）", variable=self.all_var
        )
        self.all_check.pack(side="right", padx=(0, 12))

        log_frame = ttk.Frame(self.tab_run)
        log_frame.pack(fill="both", expand=True, pady=(8, 0))
        self.log_text = tk.Text(
            log_frame,
            height=18,
            wrap="none",
            state="disabled",
            font=("Consolas", 9),
            background="#101828",
            foreground="#d0d5dd",
            insertbackground="#d0d5dd",
        )
        log_scroll = ttk.Scrollbar(log_frame, orient="vertical", command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=log_scroll.set)
        self.log_text.pack(side="left", fill="both", expand=True)
        log_scroll.pack(side="right", fill="y")

        self.log_text.tag_configure("info", foreground="#d0d5dd")
        self.log_text.tag_configure("success", foreground="#75e0a7")
        self.log_text.tag_configure("error", foreground="#fda29b")
        self.log_text.tag_configure("warn", foreground="#fec84b")

        found_frame = ttk.LabelFrame(self.tab_run, text="命中结果 · 0 组", padding=8)
        found_frame.pack(fill="x", pady=(10, 0))
        self.found_frame = found_frame

        columns = ("user", "password", "role", "status")
        self.found_tree = ttk.Treeview(
            found_frame, columns=columns, show="headings", height=6
        )
        self.found_tree.heading("user", text="用户名")
        self.found_tree.heading("password", text="密码")
        self.found_tree.heading("role", text="权限")
        self.found_tree.heading("status", text="HTTP")
        self.found_tree.column("user", width=200, anchor="w")
        self.found_tree.column("password", width=260, anchor="w")
        self.found_tree.column("role", width=90, anchor="center")
        self.found_tree.column("status", width=70, anchor="center")
        tree_scroll = ttk.Scrollbar(
            found_frame, orient="vertical", command=self.found_tree.yview
        )
        self.found_tree.configure(yscrollcommand=tree_scroll.set)
        self.found_tree.pack(side="left", fill="both", expand=True)
        tree_scroll.pack(side="right", fill="y")

    # ---------- 字典 / 输出 ----------
    def browse_users(self):
        path = filedialog.askopenfilename(title="选择用户名字典")
        if path:
            self.users_var.set(path)
            self._refresh_counts()

    def browse_passwords(self):
        path = filedialog.askopenfilename(title="选择密码字典")
        if path:
            self.passwords_var.set(path)
            self._refresh_counts()

    def browse_output(self):
        path = filedialog.asksaveasfilename(
            title="选择结果文件", defaultextension=".txt"
        )
        if path:
            self.out_var.set(path)

    def _refresh_counts(self):
        for label, var in (
            (self.users_count, self.users_var),
            (self.passwords_count, self.passwords_var),
        ):
            try:
                label.configure(text=f"{len(load_lines(var.get()))} 条")
            except OSError:
                label.configure(text="读取失败")

    # ---------- 日志 ----------
    def log(self, text: str, tag: str = "info"):
        self.log_text.configure(state="normal")
        self.log_text.insert("end", text + "\n", tag)
        lines = int(self.log_text.index("end-1c").split(".")[0])
        if lines > MAX_LOG_LINES:
            self.log_text.delete("1.0", f"{lines - 2000}.0")
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def clear_log(self):
        self.log_text.configure(state="normal")
        self.log_text.delete("1.0", "end")
        self.log_text.configure(state="disabled")

    # ---------- 配置校验 ----------
    def _collect_config(self, require_dicts: bool = True) -> dict:
        url = self.url_var.get().strip()
        if not url:
            raise ValueError("请填写登录地址（URL）")
        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("登录地址必须是完整的 http:// 或 https:// URL")
        try:
            port = parts.port or (443 if parts.scheme == "https" else 80)
        except ValueError as exc:
            raise ValueError("登录地址里的端口不合法") from exc

        users = self.users_var.get().strip()
        passwords = self.passwords_var.get().strip()
        if require_dicts:
            if not Path(users).is_file():
                raise ValueError(f"用户名字典不存在：{users}")
            if not Path(passwords).is_file():
                raise ValueError(f"密码字典不存在：{passwords}")

        out = self.out_var.get().strip()
        if not out:
            raise ValueError("请填写结果文件路径")
        out_path = Path(out)
        if not out_path.parent.exists():
            raise ValueError(f"结果文件目录不存在：{out_path.parent}")

        try:
            timeout = float(self.timeout_var.get())
            if timeout <= 0:
                raise ValueError
        except ValueError as exc:
            raise ValueError("超时必须大于 0") from exc

        try:
            delay = float(self.delay_var.get())
            if delay < 0:
                raise ValueError
        except ValueError as exc:
            raise ValueError("间隔不能小于 0") from exc

        try:
            max_errors = int(self.max_errors_var.get())
            if max_errors < 1:
                raise ValueError
        except ValueError as exc:
            raise ValueError("最大连续错误必须是正整数") from exc

        extra: dict[str, str] = {}
        for lineno, line in enumerate(
            self.extra_text.get("1.0", "end").splitlines(), start=1
        ):
            item = line.strip()
            if not item or item.startswith("#"):
                continue
            if "=" not in item:
                raise ValueError(f"附加字段第 {lineno} 行不是 K=V：{item}")
            key, value = item.split("=", 1)
            if not key.strip():
                raise ValueError(f"附加字段第 {lineno} 行的字段名为空")
            extra[key.strip()] = value.strip()

        headers: dict[str, str] = {}
        for lineno, line in enumerate(
            self.headers_text.get("1.0", "end").splitlines(), start=1
        ):
            item = line.strip()
            if not item or item.startswith("#"):
                continue
            key, sep, value = item.partition(":")
            if not sep or not key.strip():
                raise ValueError(f"附加请求头第 {lineno} 行不是 K: V：{item}")
            headers[key.strip()] = value.strip()

        return {
            "url": url,
            "host": parts.hostname,
            "port": port,
            "method": self.method_var.get(),
            "user_field": self.user_field_var.get().strip() or "username",
            "pass_field": self.pass_field_var.get().strip() or "password",
            "users_path": users,
            "passwords_path": passwords,
            "fail_text": self.fail_text_var.get(),
            "success_text": self.success_text_var.get(),
            "success_url": self.success_url_var.get(),
            "success_json": self.success_json_var.get().strip(),
            "fail_json": self.fail_json_var.get().strip(),
            "no_fail_json_check": self.no_fail_json_check_var.get(),
            "verify_url": self.verify_url_var.get().strip(),
            "verify_json": self.verify_json_var.get().strip(),
            "verify_text": self.verify_text_var.get().strip(),
            "admin_url": self.admin_url_var.get().strip(),
            "admin_json": self.admin_json_var.get().strip(),
            "unauth_url": self.unauth_url_var.get().strip(),
            "unauth_json": self.unauth_json_var.get().strip(),
            "baseline": self.baseline_var.get(),
            "csrf_field": self.csrf_field_var.get().strip(),
            "csrf_url": self.csrf_url_var.get().strip(),
            "captcha_url": self.captcha_url_var.get().strip(),
            "captcha_field": self.captcha_field_var.get().strip() or "captcha",
            "captcha_cmd": self.captcha_cmd_var.get().strip(),
            "captcha_manual": self.captcha_manual_var.get(),
            "insecure": self.insecure_var.get(),
            "extra": extra,
            "headers": headers,
            "warmup_url": self.warmup_url_var.get().strip(),
            "user_agent": self.user_agent_var.get().strip() or core.DEFAULT_UA,
            "timeout": timeout,
            "delay": delay,
            "max_errors": max_errors,
            "all": self.all_var.get(),
            "allow_public": self.public_var.get(),
            "out_path": str(out_path),
        }

    # ---------- 开始 / 停止 ----------
    def start_attack(self):
        if self.worker is not None and self.worker.is_alive():
            return
        if not self.auth_var.get():
            messagebox.showwarning(
                "需要确认授权",
                "请先勾选“我确认：只测试我拥有，或已获得明确书面授权的系统”。",
            )
            return

        try:
            cfg = self._collect_config()
        except ValueError as exc:
            messagebox.showerror("配置有误", str(exc))
            return

        try:
            public = public_ips(cfg["host"], cfg["port"])
        except socket.gaierror as exc:
            messagebox.showerror("无法解析主机", f"{cfg['host']}：{exc}")
            return

        if public and not cfg["allow_public"]:
            listed = ", ".join(str(ip) for ip in public)
            messagebox.showerror(
                "已拦截公网目标",
                f"目标解析到公网地址：{listed}\n\n"
                "本工具默认只允许本机/内网地址。\n"
                "如果这确实是你拥有或获授权的系统，请到“高级选项”勾选"
                "“允许公网目标”后再试。",
            )
            return

        if public and cfg["allow_public"]:
            listed = ", ".join(str(ip) for ip in public)
            if not messagebox.askyesno(
                "公网目标确认",
                f"目标 {cfg['host']} 解析到公网地址：\n{listed}\n\n"
                "请确认你已获得该系统的明确书面授权，且仅用于授权测试。\n"
                "继续运行？",
            ):
                return

        if not (
            cfg["fail_text"]
            or cfg["success_text"]
            or cfg["success_url"]
            or cfg["success_json"]
            or cfg["fail_json"]
            or (cfg["verify_url"] and (cfg["verify_json"] or cfg["verify_text"]))
        ):
            if not messagebox.askyesno(
                "未设置判定标志",
                "没有填写成功/失败标志，将按“是否跳转离开登录页”判断，"
                "可能把失败当成成功。\n\n仍要继续？",
            ):
                return

        if cfg["success_json"] and "=" not in cfg["success_json"]:
            messagebox.showerror(
                "成功 JSON 字段格式有误",
                "请写成 KEY=VALUE，例如 code=0（支持 a.b.c 路径）。",
            )
            return

        if cfg["fail_json"] and "=" not in cfg["fail_json"]:
            messagebox.showerror(
                "失败 JSON 字段格式有误",
                "请写成 KEY=VALUE，例如 code=1001（支持 a.b.c 路径）。",
            )
            return

        if cfg["verify_json"] and "=" not in cfg["verify_json"]:
            messagebox.showerror(
                "复验 JSON 字段格式有误",
                "请写成 KEY=VALUE，例如 code=0（支持 a.b.c 路径）。",
            )
            return

        if cfg["verify_json"] and not cfg["verify_url"]:
            messagebox.showerror(
                "缺少成功 URL",
                "填了“复验 JSON 字段”就必须同时填“成功 URL（复验）”。",
            )
            return

        if cfg["admin_json"] and "=" not in cfg["admin_json"]:
            messagebox.showerror(
                "管理员 JSON 字段格式有误",
                "请写成 KEY=VALUE，例如 code=0。",
            )
            return

        if cfg["unauth_json"] and "=" not in cfg["unauth_json"]:
            messagebox.showerror(
                "未授权 JSON 字段格式有误",
                "请写成 KEY=VALUE，例如 code=0。",
            )
            return

        # 图片验证码：没有就整块留空；填了图片地址就必须有识别方式
        if cfg["captcha_url"]:
            cfg["captcha_field"] = cfg["captcha_field"] or "captcha"
            if not cfg["captcha_cmd"] and not cfg["captcha_manual"]:
                messagebox.showerror(
                    "验证码缺少识别方式",
                    "填了“验证码图片地址”后，必须在“识别命令”和“手动输入”里二选一。\n\n"
                    "命令里用 {image} 表示图片路径，识别结果打印到 stdout。\n"
                    "如果这个站没有图片验证码，把“图片地址”留空即可。",
                )
                return
        elif cfg["captcha_cmd"] or cfg["captcha_manual"]:
            self.log(
                "[!] 没有填“验证码图片地址”，验证码相关设置会被忽略。", "warn"
            )
            cfg["captcha_field"] = ""

        # 失败 JSON 字段方向敏感：默认先用随机凭据核对；勾了“跳过自检”就按填的值直接跑
        fail_json_note = ""
        if cfg["fail_json"]:
            if cfg["no_fail_json_check"]:
                fail_json_note = (
                    "[*] 已跳过失败 JSON 字段自检，按你填的 code 直接判定。"
                )
            else:
                probe = build_namespace(cfg)
                probe.captcha_ask = self._ask_captcha_sync
                probe_opener = core.build_opener(None, cfg.get("insecure", False))
                probe.opener = probe_opener
                ok, message = core.check_fail_json(probe_opener, probe)
                if not ok:
                    messagebox.showerror("失败 JSON 字段对不上", message)
                    return
                fail_json_note = message

        if cfg["fail_text"] and not (
            cfg["success_text"]
            or cfg["success_url"]
            or cfg["success_json"]
            or cfg["fail_json"]
        ):
            self.log(
                "[!] 目前只靠“失败标志文本”判断：验证码/限流/异常页面可能被误判为成功。"
                "建议再填“成功标志文本”或“成功 JSON 字段”，最好再填“会话复验 URL”。",
                "warn",
            )

        self.stop_event.clear()
        self.clear_log()
        self.found_tree.delete(*self.found_tree.get_children())
        self.found_count = 0
        self.found_frame.configure(text="命中结果 · 0 组")
        self.progress.configure(value=0, maximum=1)
        self.status_var.set("正在启动…")
        self.start_btn.state(["disabled"])
        self.stop_btn.state(["!disabled"])
        self.notebook.select(self.tab_run)

        self.log(f"[*] 目标：{cfg['url']}", "info")
        if fail_json_note:
            self.log(fail_json_note, "info")
        if cfg["captcha_url"]:
            mode = "识别命令" if cfg["captcha_cmd"] else "手动输入"
            self.log(
                f"[*] 图片验证码：{cfg['captcha_url']} → 字段 "
                f"{cfg['captcha_field']}（{mode}）",
                "info",
            )
        if cfg["insecure"]:
            self.log(
                "[!] 已跳过 HTTPS 证书校验（--insecure）：仅限自签名/内部 CA 的"
                "授权靶场，不要用于生产系统。",
                "warn",
            )
        if cfg["headers"]:
            self.log(f"[*] 附加请求头：{', '.join(cfg['headers'])}", "info")
        if cfg["warmup_url"]:
            self.log(f"[*] 预访问地址：{cfg['warmup_url']}", "info")
        self.log(f"[*] 用户名字典：{cfg['users_path']}", "info")
        self.log(f"[*] 密码字典：{cfg['passwords_path']}", "info")
        if cfg["admin_json"] and not cfg["admin_url"]:
            self.log(
                "[!] 没有填“管理员检测 URL”，“管理员 JSON 字段”会被忽略，"
                "本次不做权限判断。",
                "warn",
            )
        if cfg["unauth_json"] and not cfg["unauth_url"]:
            self.log(
                "[!] 没有填“未授权检测 URL”，“未授权 JSON 字段”会被忽略，"
                "本次不做未授权检测。",
                "warn",
            )
        if public:
            self.log("[!] 目标在公网，请确保已获得书面授权。", "warn")

        self.worker = threading.Thread(
            target=AttackRunner(
                cfg,
                self.queue.put,
                self.stop_event,
                ask_captcha=self._prompt_captcha,
            ).run,
            daemon=True,
        )
        self.worker.start()

    def stop_attack(self):
        if self.worker is not None and self.worker.is_alive():
            self.stop_event.set()
            self.stop_btn.state(["disabled"])
            self.status_var.set("正在停止…")
            self.log("[!] 正在停止，等待当前请求结束…", "warn")

    # ---------- 演示靶场 ----------
    def start_demo(self):
        if self.demo.server is not None:
            return
        port, error = self.demo.start(DEFAULT_PORT)
        if error is not None:
            messagebox.showerror(
                "靶场启动失败",
                f"无法监听端口：{error}\n请稍后再试，或换一个端口。",
            )
            return

        self.demo_status_var.set(f"靶场 {port} 运行中")
        self.demo_start_btn.state(["disabled"])
        self.demo_stop_btn.state(["!disabled"])
        self.url_var.set(f"http://127.0.0.1:{port}/login")
        self.fail_text_var.set("用户名或密码错误")
        self.success_text_var.set("")
        self.success_url_var.set("")
        self.success_json_var.set("")
        self.fail_json_var.set("")
        self.verify_url_var.set("")
        self.verify_json_var.set("")
        self.verify_text_var.set("")
        self.admin_url_var.set("")
        self.admin_json_var.set("")
        self.unauth_url_var.set("")
        self.unauth_json_var.set("")
        self.baseline_var.set(False)
        self.csrf_field_var.set("csrf_token")
        self.csrf_url_var.set("")
        self.captcha_url_var.set("")
        self.captcha_field_var.set("captcha")
        self.captcha_cmd_var.set("")
        self.captcha_manual_var.set(False)
        self.warmup_url_var.set("")
        self.headers_text.delete("1.0", "end")
        self.method_var.set("POST")
        self.user_field_var.set("username")
        self.pass_field_var.set("password")
        self.log(f"[demo] 本地靶场已启动：http://127.0.0.1:{port}/login", "success")
        self.log(
            "[demo] 其他入口：/api（JSON 登录）· /spa（前端鉴权 code=0）· "
            "/captcha（图片验证码）· /store（商城后台）· /decoy/login（诱饵页）",
            "info",
        )
        self.log(
            "[demo] 已自动填入登录地址、失败标志和 CSRF 字段，可直接点“开始测试”。",
            "info",
        )

    def _example_port(self) -> int:
        """示例菜单不要求靶场已启动：没启动就按默认端口填，由用户自己起靶场。"""
        if self.demo.port:
            return self.demo.port
        self.log(
            f"[demo] 靶场还没启动，先按默认端口 {DEFAULT_PORT} 填好；"
            "如果你用的是别的端口，改一下地址里的端口即可。",
            "warn",
        )
        return DEFAULT_PORT

    def load_json_demo(self):
        """把靶场的 JSON 接口示例填进表单：成功/失败都 200，只能看 code。"""
        port = self._example_port()
        self.url_var.set(f"http://127.0.0.1:{port}/api/login")
        self.method_var.set("POST")
        self.user_field_var.set("username")
        self.pass_field_var.set("password")
        self.fail_text_var.set("")
        self.success_text_var.set("")
        self.success_url_var.set("")
        self.success_json_var.set("code=0")
        self.fail_json_var.set("code=1001")
        self.verify_url_var.set(f"http://127.0.0.1:{port}/api/me")
        self.verify_json_var.set("")
        self.verify_text_var.set("")
        self.admin_url_var.set(f"http://127.0.0.1:{port}/api/admin/users")
        self.admin_json_var.set("code=0")
        self.baseline_var.set(True)
        self.csrf_field_var.set("")
        self.csrf_url_var.set("")
        self.captcha_url_var.set("")
        self.captcha_cmd_var.set("")
        self.captcha_manual_var.set(False)
        self.warmup_url_var.set("")
        self.headers_text.delete("1.0", "end")
        self.log(
            "[demo] 已载入 JSON 接口示例：地址 /api/login，成功判据 code=0，"
            "失败判据 code=1001，并复验 /api/me。注意响应正文里没有“登录成功”四个字。",
            "info",
        )
        self.log(
            "[demo] 想复现误报，可以清空“会话复验 URL”并把成功判据改成文本“登录成功”。",
            "info",
        )

    def load_spa_demo(self):
        """前端鉴权示例：登录态只在前端，数据接口不校验——不登录也能读。"""
        port = self._example_port()
        self.url_var.set(f"http://127.0.0.1:{port}/spa/api/login")
        self.method_var.set("POST")
        self.user_field_var.set("username")
        self.pass_field_var.set("password")
        self.fail_text_var.set("")
        self.success_text_var.set("")
        self.success_url_var.set("")
        self.success_json_var.set("code=0")
        self.fail_json_var.set("code=1001")
        # 这个场景服务端压根不下发会话，填复验地址只会把命中全部压掉
        self.verify_url_var.set("")
        self.verify_json_var.set("")
        self.verify_text_var.set("")
        self.admin_url_var.set("")
        self.admin_json_var.set("")
        self.unauth_url_var.set(f"http://127.0.0.1:{port}/spa/api/users")
        self.unauth_json_var.set("code=0")
        self.baseline_var.set(False)
        self.csrf_field_var.set("")
        self.csrf_url_var.set("")
        self.captcha_url_var.set("")
        self.captcha_cmd_var.set("")
        self.captcha_manual_var.set(False)
        self.warmup_url_var.set("")
        self.headers_text.delete("1.0", "end")
        self.log(
            "[demo] 已载入前端鉴权示例：地址 /spa/api/login，成功判据 code=0。",
            "info",
        )
        self.log(
            "[demo] 注意：这个登录接口既不下发 Cookie，也没有服务端会话，"
            "“登录态”只是浏览器 localStorage 里的一个标记。",
            "warn",
        )
        self.log(
            "[demo] 已填好“未授权检测”：/spa/api/users —— 不登录、不带口令也返回 code=0。",
            "warn",
        )
        self.log(
            "[demo] 开跑后先看“未授权检测”那几行：不用后台账号、不用爆破，数据已经到手。",
            "info",
        )

    def load_captcha_demo(self):
        """图片验证码示例：每次尝试前先取图并识别，再提交登录。"""
        port = self._example_port()
        self.url_var.set(f"http://127.0.0.1:{port}/captcha/login")
        self.method_var.set("POST")
        self.user_field_var.set("username")
        self.pass_field_var.set("password")
        self.fail_text_var.set("用户名或密码错误")
        self.success_text_var.set("")
        self.success_url_var.set("")
        self.success_json_var.set("")
        self.fail_json_var.set("")
        self.verify_url_var.set("")
        self.verify_json_var.set("")
        self.verify_text_var.set("")
        self.admin_url_var.set("")
        self.admin_json_var.set("")
        self.unauth_url_var.set("")
        self.unauth_json_var.set("")
        self.baseline_var.set(False)
        self.csrf_field_var.set("")
        self.csrf_url_var.set("")
        self.captcha_url_var.set(f"http://127.0.0.1:{port}/captcha/image")
        self.captcha_field_var.set("captcha")
        self.captcha_cmd_var.set("")
        self.captcha_manual_var.set(True)
        self.warmup_url_var.set("")
        self.headers_text.delete("1.0", "end")
        self.log(
            "[demo] 已载入图片验证码示例：登录地址 /captcha/login，图片 /captcha/image。",
            "info",
        )
        self.log(
            "[demo] 默认“手动输入”：每试一组会弹窗，让你看图输入一次验证码。",
            "warn",
        )
        self.log(
            "[demo] 想批量跑，把“识别命令”填成你自己的 OCR 命令，"
            "命令里用 {image} 表示图片路径。",
            "info",
        )

    def _reset_request_extras(self):
        self.warmup_url_var.set("")
        self.headers_text.delete("1.0", "end")

    def load_store_demo(self):
        """PHP 商城风格：嵌套字段 + AJAX 头 + 先 GET 登录页拿会话。"""
        port = self._example_port()
        base = f"http://127.0.0.1:{port}"
        self.url_var.set(f"{base}/store/passport/login")
        self.method_var.set("POST")
        self.user_field_var.set("User[user_name]")
        self.pass_field_var.set("User[password]")
        self.fail_text_var.set("")
        self.success_text_var.set("")
        self.success_url_var.set("")
        self.success_json_var.set("code=1")
        self.fail_json_var.set("code=0")
        self.verify_url_var.set("")
        self.verify_json_var.set("")
        self.verify_text_var.set("")
        self.admin_url_var.set("")
        self.admin_json_var.set("")
        self.unauth_url_var.set("")
        self.unauth_json_var.set("")
        self.baseline_var.set(False)
        self.csrf_field_var.set("")
        self.csrf_url_var.set("")
        self.captcha_url_var.set("")
        self.captcha_cmd_var.set("")
        self.captcha_manual_var.set(False)
        self.warmup_url_var.set(f"{base}/store")
        self.headers_text.delete("1.0", "end")
        self.headers_text.insert("1.0", "X-Requested-With: XMLHttpRequest")
        self.log(
            "[demo] 已载入商城后台示例：登录接口 /store/passport/login，"
            "字段 User[user_name] / User[password]，成功判据 code=1。",
            "info",
        )
        self.log(
            "[demo] 该接口要求 X-Requested-With: XMLHttpRequest，并要先 GET /store "
            "拿会话 Cookie；对应“附加请求头”和“预访问地址”。",
            "info",
        )

    def run_diagnose(self):
        """不跑字典，只用几组错误凭据探测目标到底是不是登录接口。"""
        try:
            cfg = self._collect_config(require_dicts=False)
        except ValueError as exc:
            messagebox.showerror("配置有误", str(exc))
            return

        try:
            public = public_ips(cfg["host"], cfg["port"])
        except socket.gaierror as exc:
            messagebox.showerror("无法解析主机", f"{cfg['host']}：{exc}")
            return
        if public and not cfg["allow_public"]:
            listed = ", ".join(str(ip) for ip in public)
            messagebox.showerror(
                "已拦截公网目标",
                f"目标解析到公网地址：{listed}\n\n"
                "本工具默认只允许本机/内网地址。\n"
                "如果这确实是你拥有或获授权的系统，请到“高级选项”勾选"
                "“允许公网目标”后再试。",
            )
            return

        namespace = build_namespace(cfg)
        opener = core.build_opener(None, cfg.get("insecure", False))
        namespace.opener = opener
        if cfg.get("captcha_url") and cfg.get("captcha_manual"):
            namespace.captcha_ask = self._ask_captcha_sync

        self.notebook.select(self.tab_run)
        self.log(f"[diag] 开始体检：{cfg['url']}", "info")
        try:
            results = core.diagnose(opener, namespace)
        except Exception as exc:  # noqa: BLE001 - 体检不应把界面打挂
            self.log(f"[diag] 体检失败：{exc}", "error")
            return

        level_map = {"ok": "success", "warn": "warn", "info": "info"}
        for level, text in results:
            self.log(text, level_map.get(level, "info"))
        self.log(
            "[diag] 体检结束。以上只是线索，最终以正确口令或会话复验为准。", "info"
        )

    def stop_demo(self):
        if self.demo.server is None:
            return
        self.demo.stop()
        self.demo_status_var.set("靶场：未启动")
        self.demo_start_btn.state(["!disabled"])
        self.demo_stop_btn.state(["disabled"])
        self.log("[demo] 靶场已停止", "info")

    # ---------- 队列 / 收尾 ----------
    def _prompt_captcha(self, image_path: str) -> str:
        """后台线程调用：请界面线程弹窗，阻塞等到输入完成或用户停止。"""
        box = {"answer": ""}
        done = threading.Event()
        self.queue.put(("captcha_prompt", image_path, box, done))
        while not done.wait(0.1):
            if self.stop_event.is_set():
                return ""
        return box["answer"]

    def _ask_captcha_sync(self, image_path: str) -> str:
        """在界面线程弹出验证码输入窗口；返回空字符串表示取消。"""
        top = tk.Toplevel(self.root)
        top.title("输入图片验证码")
        top.transient(self.root)
        top.resizable(False, False)
        frame = ttk.Frame(top, padding=14)
        frame.pack(fill="both", expand=True)

        try:
            source = tk.PhotoImage(file=image_path)
            photo = source.zoom(2, 2)
            label = ttk.Label(frame, image=photo)
            label.image = photo  # type: ignore[attr-defined]
            label.image_source = source  # type: ignore[attr-defined]
            label.pack()
        except tk.TclError:
            ttk.Label(
                frame, text=f"窗口里没法预览这张图，已保存到：\n{image_path}"
            ).pack()
            ttk.Button(
                frame,
                text="用系统看图打开",
                command=lambda: os.startfile(image_path),
            ).pack(pady=(6, 0))

        ttk.Label(frame, text="请输入图片里的字符，然后回车：").pack(pady=(10, 4))
        entry = ttk.Entry(frame, width=18)
        entry.pack()
        entry.focus_set()
        result = {"answer": ""}

        def confirm(_event=None):
            result["answer"] = entry.get().strip()
            top.destroy()

        def cancel():
            result["answer"] = ""
            top.destroy()

        buttons = ttk.Frame(frame)
        buttons.pack(pady=(10, 0))
        ttk.Button(buttons, text="确定", command=confirm).pack(side="left", padx=4)
        ttk.Button(buttons, text="取消", command=cancel).pack(side="left", padx=4)

        top.bind("<Return>", confirm)
        top.bind("<Escape>", cancel)
        top.protocol("WM_DELETE_WINDOW", cancel)
        top.grab_set()
        self.root.wait_window(top)
        return result["answer"]

    def _poll(self):
        try:
            while True:
                event = self.queue.get_nowait()
                self._handle_event(event)
        except queue.Empty:
            pass
        self.root.after(100, self._poll)

    def _handle_event(self, event):
        kind = event[0]
        if kind == "started":
            total = max(int(event[1]), 1)
            self.progress.configure(maximum=total, value=0)
            self.status_var.set(f"测试中… 0/{total}")
            self.log(f"[*] 共 {total} 种组合", "info")
        elif kind == "progress":
            done, total = event[1], max(int(event[2]), 1)
            self.progress.configure(maximum=total, value=done)
            self.status_var.set(f"测试中… {done}/{total}")
        elif kind == "attempt":
            _, username, password, status, _ok = event
            self.log(f"[-] {username}:{password}  (HTTP {status})", "info")
        elif kind == "found":
            _, username, password, status, is_admin = event
            role_text = "管理员" if is_admin else "普通"
            self.found_tree.insert(
                "", "end", values=(username, password, role_text, status)
            )
            self.found_count += 1
            self.found_frame.configure(text=f"命中结果 · {self.found_count} 组")
            tag = "  [管理员]" if is_admin else ""
            self.log(
                f"[+] 命中：{username}:{password}  (HTTP {status}){tag}", "success"
            )
        elif kind == "log":
            _, level, message = event
            self.log(message, level)
        elif kind == "captcha_prompt":
            _, image_path, box, done = event
            try:
                box["answer"] = self._ask_captcha_sync(image_path)
            finally:
                done.set()
        elif kind == "done":
            self._finish(event[1])

    def _finish(self, summary: dict):
        self.start_btn.state(["!disabled"])
        self.stop_btn.state(["disabled"])
        self.progress.configure(
            maximum=max(int(summary["total"]), 1), value=summary["attempts"]
        )

        if summary["interrupted"]:
            self.status_var.set(f"已停止：{summary['attempts']} 次尝试")
            self.log(f"[!] 已停止，共 {summary['attempts']} 次尝试", "warn")
        elif summary["found"]:
            admin_info = (
                f"，其中管理员 {summary.get('admins', 0)} 组"
                if summary.get("admins")
                else ""
            )
            self.status_var.set(f"完成：找到 {summary['found']} 组{admin_info}")
        else:
            self.status_var.set(f"完成：未找到（{summary['attempts']} 次尝试）")

        self.log(
            f"[*] 完成：{summary['attempts']} 次尝试，"
            f"用时 {summary['elapsed']:.2f}s，约 {summary['rate']:.1f} 次/秒",
            "info",
        )
        if summary["found"]:
            debug_path = Path(summary["out_path"]).with_name("hits_debug.log")
            self.log(f"[*] 命中详情（HTTP/最终 URL/页面片段）：{debug_path}", "info")

        if summary["found"] and not summary["interrupted"]:
            messagebox.showinfo(
                "测试完成",
                f"找到 {summary['found']} 组有效口令。\n\n"
                f"结果已写入：\n{summary['out_path']}\n\n"
                "命中详情见 hits_debug.log，可逐条核对。",
            )

    def _on_close(self):
        if self.worker is not None and self.worker.is_alive():
            if not messagebox.askyesno("退出", "测试仍在进行，确定停止并退出？"):
                return
            self.stop_event.set()
            self.worker.join(timeout=2)
        self.demo.stop()
        self.root.destroy()


def _smoke_test() -> int:
    """打包后自检：启动内置靶场，把 HTML、JSON、前端鉴权、失败 JSON、图片验证码、
    商城后台（请求头+会话）六种判定各跑一次，并确认“失败 JSON 字段填反”会被拦下。"""
    demo = DemoController()
    port, error = demo.start(8920, captcha_code="4821")
    if error is not None:
        return 3

    base_cfg = {
        "method": "POST",
        "user_field": "username",
        "pass_field": "password",
        "users_path": str(default_wordlist("users.txt")),
        "passwords_path": str(default_wordlist("passwords.txt")),
        "csrf_field": "",
        "csrf_url": "",
        "extra": {},
        "user_agent": "gui-smoke-test/1.0",
        "timeout": 5.0,
        "delay": 0.0,
        "max_errors": 5,
        "all": False,
        "fail_json": "",
        "headers": {},
        "warmup_url": "",
        "captcha_url": "",
        "captcha_field": "captcha",
        "captcha_cmd": "",
        "captcha_manual": False,
    }
    scenarios = [
        {
            "url": f"http://127.0.0.1:{port}/login",
            "fail_text": "用户名或密码错误",
            "success_text": "",
            "success_url": "",
            "success_json": "",
            "verify_url": "",
            "baseline": False,
            "csrf_field": "csrf_token",
        },
        {
            "url": f"http://127.0.0.1:{port}/api/login",
            "fail_text": "",
            "success_text": "",
            "success_url": "",
            "success_json": "code=0",
            "verify_url": f"http://127.0.0.1:{port}/api/me",
            "baseline": True,
        },
        {
            "url": f"http://127.0.0.1:{port}/spa/api/login",
            "fail_text": "",
            "success_text": "",
            "success_url": "",
            "success_json": "code=0",
            "verify_url": "",
            "baseline": False,
            "csrf_field": "",
            "unauth_url": f"http://127.0.0.1:{port}/spa/api/users",
            "unauth_json": "code=0",
        },
        {
            "url": f"http://127.0.0.1:{port}/api/login",
            "fail_text": "",
            "success_text": "",
            "success_url": "",
            "success_json": "",
            "fail_json": "code=1001",
            "verify_url": "",
            "baseline": False,
            "csrf_field": "",
        },
        {
            "url": f"http://127.0.0.1:{port}/captcha/login",
            "fail_text": "用户名或密码错误",
            "success_text": "",
            "success_url": "",
            "success_json": "",
            "verify_url": "",
            "baseline": False,
            "csrf_field": "",
            "captcha_url": f"http://127.0.0.1:{port}/captcha/image",
            "captcha_field": "captcha",
            "captcha_manual": True,
        },
        {
            "url": f"http://127.0.0.1:{port}/store/passport/login",
            "fail_text": "",
            "success_text": "",
            "success_url": "",
            "success_json": "code=1",
            "fail_json": "code=0",
            "verify_url": "",
            "baseline": False,
            "csrf_field": "",
            "user_field": "User[user_name]",
            "pass_field": "User[password]",
            "headers": {"X-Requested-With": "XMLHttpRequest"},
            "warmup_url": f"http://127.0.0.1:{port}/store",
        },
    ]

    out = app_dir() / "smoke_found.txt"
    try:
        for index, extra in enumerate(scenarios):
            cfg = {**base_cfg, **extra, "out_path": str(out)}
            events = []
            AttackRunner(
                cfg,
                events.append,
                threading.Event(),
                ask_captcha=lambda _path: "4821",
            ).run()
            done = [event for event in events if event[0] == "done"][-1][1]
            if done["found"] < 1:
                return 1 + index

        # 失败 JSON 字段的自检：填反了必须被拦下，填对了必须放行
        guard_cfg = {
            **base_cfg,
            "url": f"http://127.0.0.1:{port}/api/login",
            "fail_text": "",
            "success_text": "",
            "success_url": "",
            "success_json": "",
            "fail_json": "msg=登录成功",
            "verify_url": "",
            "baseline": False,
            "csrf_field": "",
        }
        for spec, expect_ok in (("msg=登录成功", False), ("code=1001", True)):
            guard_cfg["fail_json"] = spec
            namespace = build_namespace(guard_cfg)
            opener = core.build_opener(None, guard_cfg.get("insecure", False))
            namespace.opener = opener
            ok, _message = core.check_fail_json(opener, namespace)
            if ok is not expect_ok:
                return 9

        # HTTPS 证书校验开关：insecure 必须真的关掉校验，默认必须开着
        if core.make_ssl_context(True).verify_mode != ssl.CERT_NONE:
            return 8
        if core.make_ssl_context(False).verify_mode != ssl.CERT_REQUIRED:
            return 8
        return 0
    except Exception:
        return 2
    finally:
        demo.stop()
        try:
            out.unlink()
        except OSError:
            pass


def main():
    try:
        import ctypes

        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass

    if "--smoke-test" in sys.argv:
        sys.exit(_smoke_test())

    if "--self-test" in sys.argv:
        for name in ("users.txt", "passwords.txt"):
            if not default_wordlist(name).is_file():
                sys.exit(2)
        root = tk.Tk()
        App(root)
        root.update_idletasks()
        root.update()
        root.destroy()
        return

    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
