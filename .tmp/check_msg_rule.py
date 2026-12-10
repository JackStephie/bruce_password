# -*- coding: utf-8 -*-
"""用 msg 文案当失败 JSON 判据时，各种响应的判定结果。"""
import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import bruteforce as b

args = SimpleNamespace(
    url="https://target/login",
    fail_json="msg=登录失败, 用户名或密码错误",
    success_json="",
    success_text="",
    success_url="",
    fail_text="",
    baseline=None,
)

cases = [
    ("失败：文案完全一致", '{"code":1001,"msg":"登录失败, 用户名或密码错误"}'),
    ("失败：全角逗号", '{"code":1001,"msg":"登录失败，用户名或密码错误"}'),
    ("失败：末尾多个句号", '{"code":1001,"msg":"登录失败, 用户名或密码错误。"}'),
    ("失败：另一种失败（账号锁定）", '{"code":1002,"msg":"账号已锁定"}'),
    ("失败：另一种失败（验证码）", '{"code":1003,"msg":"验证码错误"}'),
    ("成功：msg 文案不同", '{"code":0,"msg":"登录成功"}'),
    ("成功：没有 msg 字段", '{"code":0}'),
]
for name, body in cases:
    state = b.json_rule_state(body, args.fail_json)
    judge = b._basic_judge(args, 200, args.url, body)
    print(f"{name}: fail_state={state} -> judge={judge}")
