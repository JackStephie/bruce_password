# -*- coding: utf-8 -*-
"""只填 fail_json 时，各种响应分别怎么判。"""
import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import bruteforce as b

args = SimpleNamespace(
    url="http://x/login",
    fail_json="code=1001",
    success_json="",
    success_text="",
    success_url="",
    fail_text="",
    baseline=None,
)

cases = [
    ("失败响应 code=1001", '{"code":1001,"msg":"用户名或密码错误"}'),
    ("成功响应 code=0", '{"code":0,"msg":"ok"}'),
    ("成功响应里没有 code 字段", '{"ok":true}'),
    ("成功响应是 HTML 页面", "<html>welcome</html>"),
]
for name, body in cases:
    state = b.json_rule_state(body, args.fail_json)
    print(f"{name}: fail_state={state} -> _basic_judge={b._basic_judge(args, 200, args.url, body)}")
