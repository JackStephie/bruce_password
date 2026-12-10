# 本地登录暴力破解实验（授权测试）

一套零依赖的教学示例：一个**故意脆弱**的本地登录靶场 + 一个可配置的登录口令枚举工具。
只用 Python 标准库，Python 3.9+ 即可运行，不需要安装 Flask / requests。

> ⚠️ **授权边界**：只在你自己拥有、或拿到明确书面授权的系统上使用。
> 对别人的网站做口令枚举，在中国和大多数国家都可能构成违法（如《刑法》285 条、
> 《网络安全法》），即使只是“试一下”也不行。本工具默认只允许回环/内网地址。

---

## 文件结构

```
.
├── gui.py                # 图形界面（打包 exe 的入口）
├── run_demo.py           # 命令行一键演示：起靶场 → 跑破解 → 关靶场
├── demo_server.py        # 本地登录靶场（故意无速率限制、无锁定）
├── bruteforce.py         # 命令行登录口令枚举工具
├── wordlists/
│   ├── users.txt         # 演示用户名
│   └── passwords.txt     # 演示口令
├── dist/BruteForceLab/   # 打包好的 Windows 图形版（exe + _internal）
├── BruteForceLab_win64.zip  # 图形版分发包
├── found.txt             # 运行后生成：命中的 用户名:口令
├── demo_server.log       # 一键运行时生成：靶场请求日志
└── README.md
```

靶场内置账号（仅用于本地演示）：

| 用户名 | 密码 |
| --- | --- |
| admin | admin123 |
| alice | Summer2024! |
| bob | password |
| test | test |

---

## 图形界面（exe，推荐）

已打包好 Windows 图形版：

- 直接运行：`dist/BruteForceLab/BruteForceLab.exe`
- 分发压缩包：`BruteForceLab_win64.zip`

双击 `BruteForceLab.exe` 即可。**`_internal` 文件夹必须和 exe 放在一起，不能只复制 exe。**
如果 Windows 提示“已保护你的电脑”，点“更多信息 → 仍要运行”。

使用步骤：

1. 顶部 **“登录地址”** 填完整 URL，例如 `http://127.0.0.1:8900/login`。
2. 字典默认已内置；也可以点“浏览…”换自己的。
3. 在“失败标志文本”填登录失败页面的固定文字，例如 `用户名或密码错误`。
4. 勾选底部的授权确认，点 **“开始测试”**。
5. 默认会**找完全部组合**，命中的结果都显示在“运行日志”页的“命中结果”表里，
   并写入结果文件。觉得太多或太慢，点“停止”即可，已经找到的结果会保留。
6. 只想找到第一组就停：到“运行日志”页顶部，取消勾选 **“找到后继续（列出全部）”**。

**本地自测**：点“启动本地演示靶场”，程序会自动填好登录地址、失败标志和
CSRF 字段；勾选授权确认后直接点“开始测试”。演示账号 `admin / admin123`。

字段名、CSRF、附加字段、超时、间隔、是否找全部组合都在“高级选项”。
**“允许公网目标”在“高级选项”最上方的“公网靶场”区域**；高级选项内容较多，
可以用右侧滚动条或鼠标滚轮向下看。默认只允许本机/内网地址，勾选公网后仍会二次确认。

> 为什么是目录版而不是单文件 exe：单文件 exe 每次启动都要解压到 `%TEMP%`，
> 部分安全软件/受限环境会拦截解压；目录版启动更快，也更稳定。

### 命中但不能登录？先排除误报

只填“失败标志文本”时，验证码、限流、CSRF 错误页里也可能没有那句失败提示，
从而被误判为成功。建议：

1. **优先填“成功标志文本”**：登录后才出现的文字，例如“退出登录”、用户名、
   后台菜单名；或者填“成功 URL 包含”，例如 `/welcome`、`/dashboard`。
   填了成功标志后，工具只认它，不再用“失败标志不存在”兜底。
2. 查看结果文件旁的 **`hits_debug.log`**：每条命中都记录了 HTTP 状态、
   最终 URL 和前 800 字符页面内容。最终 URL 还是 `/login`、或页面含
   “验证码/错误/限流”，就是误报。
3. 工具遇到 `429`、验证码、账号锁定、CSRF 失败等页面会自动停止，避免继续误报。
4. 如果站点有风控，适当增加“间隔（秒）”，不要高频请求。

---

## 命令行方式一：一键运行

```powershell
python run_demo.py
```

脚本会自动完成：启动靶场 → 等端口就绪 → 运行 `bruteforce.py` → 结束后关闭靶场。
想列出所有有效组合：

```powershell
python run_demo.py --all
```

> 之前在 VS Code 里点“运行”跑不起来，常见原因是 Python 扩展 / Code Runner
> 复用同一个终端或输出面板，而靶场是阻塞运行的服务，会一直占着它。
> 用 `run_demo.py` 就不需要两个终端，正常结束时会自动关闭靶场。

---

## 命令行方式二：两个终端（想边跑边看服务端日志）

在 VS Code 里按 ``Ctrl+Shift+` `` 新建**第二个**终端（或点终端面板右上角的 `+`）。
不要用右上角的“运行”按钮在同一个终端里连续跑两个文件。

**终端 1：启动靶场**

```powershell
python demo_server.py
# [demo] 靶场已启动: http://127.0.0.1:8900/login
```

**终端 2：运行枚举**

```powershell
python bruteforce.py `
  --url http://127.0.0.1:8900/login `
  --users wordlists/users.txt `
  --passwords wordlists/passwords.txt `
  --fail-text "用户名或密码错误" `
  --csrf-field csrf_token
```

预期输出（admin 在第 3 次命中后停止）：

```
[*] 目标: http://127.0.0.1:8900/login
[*] 用户名 5 个 × 密码 6 个 = 最多 30 次尝试
[*] CSRF 字段: csrf_token（每次尝试前刷新 token）

[-] admin:123456  (HTTP 200)
[-] admin:password  (HTTP 200)
[+] 命中: admin:admin123  (HTTP 200)

[*] 完成: 3 次尝试，用时 0.05s，约 60.0 次/秒
[*] 有效组合 1 组，已写入 found.txt
```

想找出所有有效组合就加 `--all`；想少打印失败行就加 `--quiet`。

---

## 参数说明

| 参数 | 说明 |
| --- | --- |
| `--url` | 登录请求地址（表单的 `action`） |
| `--users` / `--passwords` | 用户名/密码字典，每行一个，`#` 开头为注释 |
| `--user-field` / `--pass-field` | 表单字段名，默认 `username` / `password` |
| `--method` | `POST`（默认）或 `GET` |
| `--fail-text` | 响应里出现该文本 = 登录失败（最常用） |
| `--success-text` | 响应里出现该文本 = 登录成功 |
| `--success-url` | 最终 URL 包含该文本 = 登录成功 |
| `--csrf-field` | CSRF 隐藏字段名；设置后每次尝试前先 GET 页面取 token |
| `--csrf-url` | 获取 token 的页面地址；默认与 `--url` 相同 |
| `--extra K=V` | 附加固定字段，可重复，如 `--extra submit=登录` |
| `--delay` | 每次尝试间隔秒数，默认 0 |
| `--timeout` | 单次请求超时，默认 5 秒 |
| `--all` | 命中后继续，列出所有有效组合 |
| `--out` | 结果文件，默认 `found.txt` |
| `--quiet` | 只输出命中结果 |
| `--max-errors` | 连续网络错误达到该数就中止，默认 10 |
| `--allow-public` | 允许公网目标；仅在你已获书面授权时使用 |

判定顺序：先排除 401/403/404/5xx，然后看 `--success-text` → `--success-url` →
`--fail-text`；三者都没给时，兜底把“被重定向离开登录路径”视为成功。

---

## 适配你自己的网站

1. **看字段名**：浏览器 F12 → Network → 提交一次登录 → 看 Form Data 里的
   `username` / `password` 实际叫什么，用 `--user-field`、`--pass-field` 对应。
2. **看失败标志**：故意输错一次，挑一段只会在失败页出现的文字传给 `--fail-text`
   （比如“密码错误”“Invalid credentials”）。
3. **有 CSRF token**：看表单里有没有 `<input type="hidden" name="...">`，
   把 name 传给 `--csrf-field`。如果登录页和登录接口不是同一个地址，
   再用 `--csrf-url` 指向带表单的页面。
4. **有额外字段**（如 `submit=登录`、`remember=1`）：用 `--extra` 补上。
5. **登录接口是 JSON**：本工具只发 `application/x-www-form-urlencoded`。
   如果你的接口只收 JSON，改 `attempt()` 里构造请求的部分即可
   （用 `json.dumps` 作为 body、`Content-Type: application/json`）。

> 靶场故意没有速率限制和账户锁定，所以本地跑得很快。真实系统通常有
> WAF、验证码、锁定策略，不要用它去“验证”别人的站点。
>
> 靶场默认只监听 `127.0.0.1`，不要改成 `0.0.0.0` 后暴露到局域网或公网。

---

## 防御建议（做完实验后可以对照加固）

- **速率限制**：按 IP + 账号维度限流，例如 5 次/分钟，超限退避。
- **账户锁定/渐进延迟**：连续失败后锁定一段时间或指数退避，避免无限尝试。
- **多因素认证（MFA）**：口令正确也还需要第二因素。
- **强口令策略**：长度优先，拒绝常见弱口令（可对照 Have I Been Pwned 的 k-匿名接口）。
- **统一错误信息**：不要区分“用户不存在”和“密码错误”，避免用户名枚举。
- **CSRF token + SameSite Cookie**：本靶场已演示。
- **日志与告警**：对同一 IP/账号的密集失败登录告警。
- **CAPTCHA**：在多次失败后介入。

---

## 重新打包 exe

```powershell
python -m pip install pyinstaller -i https://mirrors.aliyun.com/pypi/simple/
python -m PyInstaller --noconfirm --onedir --windowed --name BruteForceLab `
  --add-data "wordlists;wordlists" gui.py
```

产物在 `dist/BruteForceLab/`。用目录版而不是 `--onefile`：单文件 exe 每次启动
都要解压到 `%TEMP%`，在部分安全软件或受限环境里会被拦截。

---

## 说明

- 工具是**单线程**的，故意不追求极限速度；本地测试足够，也避免把自己的靶场打挂。
- 每次运行会清空 `found.txt` 再写入，避免旧结果混淆。
- 默认端口是 `8900`；若被占用，用 `--port` 换一个（如 `python run_demo.py --port 8901`）。
- 仅用于学习“暴力破解为什么危险、该怎么防”，请勿用于未授权系统。
