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
├── test_detection.py     # 判定逻辑回归测试（六种成功/失败信号组合）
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

| 用户名 | 密码 | 角色 | 能进 `/admin` |
| --- | --- | --- | --- |
| admin | admin123 | 管理员 | ✅ |
| alice | Summer2024! | 管理员 | ✅ |
| bob | password | 普通用户 | ❌ 403 |
| test | test | 普通用户 | ❌ 403 |

角色用来演示**认证通过 ≠ 有权限**：`bob` 能登录成功，但访问管理接口会被 403。

| 路径 | 需要角色 | 返回 |
| --- | --- | --- |
| `/admin` | 管理员 | 200 页面 / 403 |
| `/api/admin/users` | 管理员 | `{"code":0,"data":[...]}` / 403 |
| `/api/me` | 登录即可 | `{"code":0,"user":"admin","role":"admin"}` / 401 |

---

## 靶场地址一览（demo_server.py）

靶场不是一个地址，是一组路由。默认监听 `http://127.0.0.1:8900`，端口被占用时
可用 `python demo_server.py --port 8901` 换一个。

| 方法 | 路径 | 需要登录 | 角色要求 | 返回 | 用途 |
| --- | --- | --- | --- | --- | --- |
| GET | `/` | 否 | — | 303 → `/login` | 首页跳转 |
| GET | `/login` | 否 | — | 200 登录表单（含 `csrf_token`） | 浏览器里看登录页；“CSRF 字段”从这里取 token |
| POST | `/login` | 否 | — | 成功 `303 → /welcome`；失败 `200` + “用户名或密码错误”；CSRF 错 `400` | **登录地址（表单模式）** |
| GET | `/simple` | 否 | — | 200 登录表单，**故意不带 CSRF** | 演示“有些页面就是没有 token” |
| POST | `/simple/login` | 否 | — | 成功 `303 → /welcome`；失败 `200` + 错误提示 | **登录地址（无 CSRF 模式）** |
| GET | `/welcome` | 是 | 任意 | 200 成功页，显示用户名和角色 | 会话复验地址（HTML 模式） |
| GET | `/admin` | 是 | 管理员 | 管理员 `200` 后台页；普通用户 `403`；未登录 `303` | 权限检测（HTML 模式） |
| GET | `/logout` | 否 | — | 303 → `/login`，清空会话 | 退出登录 |
| GET | `/api` | 否 | — | 200 页面，前端 `fetch` + `alert('登录成功')` | 体验“弹窗里才有成功二字”，不是登录接口 |
| POST | `/api/login` | 否 | — | 成功/失败**都 200**，`{"code":0}` / `{"code":1001}` | **登录地址（JSON 模式）** |
| GET | `/api/me` | 是 | 任意 | 已登录 `{"code":0,"user":...,"role":...}`；未登录 `{"code":401}` | **会话复验 URL** |
| GET | `/api/admin/users` | 是 | 管理员 | 管理员 `200 {"code":0,"data":[...]}`；普通用户 `403 {"code":403}`；未登录 `401` | **管理员检测 URL** |
| GET | `/decoy`、`/decoy/login` | 否 | — | 200 成功页外观，**从不下发会话** | 假阳性诱饵：文本判据必然误报 |
| POST | `/decoy/login` | 否 | — | 同上的 POST 版 | 假阳性诱饵 |
| 其他 | 任意 | — | — | 404 | — |

### 工具里怎么把这几个地址填进去

**A. 表单登录（最传统）**

```
登录地址      http://127.0.0.1:8900/login
失败标志文本  用户名或密码错误
CSRF 字段     csrf_token
```

**B. JSON 接口登录（成功失败都 200）**

```
登录地址        http://127.0.0.1:8900/api/login
成功 JSON 字段  code=0
成功 URL（复验） http://127.0.0.1:8900/api/me
```

**C. 登录接口不给判据，只看登录后的地址**

```
登录地址        http://127.0.0.1:8900/login
CSRF 字段       csrf_token
成功 URL（复验） http://127.0.0.1:8900/api/me
复验 JSON 字段   code=0
```

**D. 顺带识别管理员**

```
管理员检测 URL   http://127.0.0.1:8900/api/admin/users
管理员 JSON 字段 code=0
```

### 用 curl 直接验证这些地址

```powershell
# 1) 表单登录（先拿 CSRF，再提交）
curl.exe -s -c ck.txt http://127.0.0.1:8900/login          # 页面里有 csrf_token
curl.exe -s -b ck.txt -c ck.txt -i -X POST `
  -d "username=admin&password=admin123&csrf_token=上一步取到的值" `
  http://127.0.0.1:8900/login                                # 期望 303 → /welcome

# 2) JSON 登录（不需要 CSRF）
curl.exe -s -X POST -d "username=admin&password=admin123" `
  http://127.0.0.1:8900/api/login                            # {"code": 0, ...}

# 3) 会话复验
curl.exe -s -b ck.txt http://127.0.0.1:8900/api/me           # {"code":0,"user":"admin","role":"admin"}

# 4) 权限检测（换 bob 的会话就是 403）
curl.exe -s -o NUL -w "HTTP %{http_code}`n" -b ck.txt `
  http://127.0.0.1:8900/api/admin/users                       # HTTP 200 / 403
```

> 记住三个地址的分工：**`/login` 或 `/api/login` 是提交口令的地方，
> `/api/me` 用来确认“是否真的登录”，`/api/admin/users` 用来确认“有没有权限”。**

---

## 为什么有些页面没有 CSRF token

CSRF token 是为了防“**别的网站冒用你浏览器里的登录态**”发请求。它成立的前提是：
浏览器会自动带上 Cookie。所以只要这个前提不成立，或者有别的等价防护，就**不需要** token。

常见的六种情况：

| 情况 | 为什么不需要 token |
| --- | --- |
| 前后端分离的 JSON 接口 | 请求要带自定义头（`X-Requested-With`、`Authorization`）或触发 CORS 预检，别的站点伪造不出来 |
| 用 `Authorization: Bearer` 认证 | 凭据在请求头里，浏览器不会自动附带，天然没有 CSRF 面 |
| `SameSite=Strict/Lax` 的 Cookie | 跨站请求根本带不上 Cookie，token 变成冗余 |
| 移动端 / App 接口 | 不是浏览器环境，没有“自动带 Cookie”这回事 |
| 只读接口（GET，无副作用） | 没有可被利用的状态变更 |
| 用了替代方案 | 双重提交 Cookie、`Origin`/`Referer` 校验、自定义头校验 |

还有一类是“**就是没做**”：老系统、内部系统、赶工上线的接口，确实没加防护。
这在测试里是**漏洞线索**（不是“页面坏了”）。

### 怎么判断一个页面有没有

1. 浏览器打开登录页 → F12 → **Elements**，搜 `<input type="hidden"`。
   有 `name="csrf_token"` / `name="_token"` / `name="authenticity_token"` 之类，就是有。
2. 或者看 Network → 提交一次登录 → **Payload / Form Data** 里有没有那个字段。
3. 工具的「诊断接口」也会直接告诉你：

```
[*] 页面里的隐藏字段：csrf_token（通常就是 CSRF token，填到 --csrf-field）
[*] 页面里没有隐藏字段：这个登录接口多半不需要 CSRF，CSRF 字段留空即可
```

### 工具怎么处理“没有 token 的页面”

| 你的操作 | 工具行为 |
| --- | --- |
| CSRF 字段**留空** | 完全不取 token，直接提交。**这是正确做法** |
| 填了字段名，但页面上没有 | 自动降级：打印一次警告，改成不带 token 继续跑（不会卡死） |
| 填了字段名 + 打开「要求必须有 CSRF」 | 严格模式：找不到字段就报错停止，适合确认“到底是不是漏了防护” |

命令行对应 `--csrf-field`、`--csrf-required`；界面里是「高级选项 → CSRF 字段」，
严格模式目前只在命令行提供。

靶场里专门放了两个对照页面：

```
/simple        → 故意不带 CSRF 的登录页（POST /simple/login）
/login         → 带 CSRF 的登录页（POST /login）
```

同一个工具、同一份字典，两边都该命中 4 组——区别只在于要不要先取 token。

---

## 图形界面 exe 使用说明（推荐，不用装 Python）

### 1. 程序在哪、目录长什么样

| 位置 | 说明 |
| --- | --- |
| `BruteForceLab_win64.zip` | 分发包（推荐发给别人用这个） |
| `dist/BruteForceLab/` | 解包后的程序目录 |
| `BruteForceLab_win64/BruteForceLab/` | 当前工作用的那份 |

解压后必须保持这个结构，**exe 和 `_internal` 是绑定的，只拷 exe 一定启动失败**：

```
BruteForceLab\
├── BruteForceLab.exe      ← 双击这个
├── _internal\             ← 运行库 + 内置字典，不能删、不能改名
│   └── wordlists\
│       ├── users.txt      （5 个演示用户名）
│       └── passwords.txt  （6 个演示口令）
├── README.md
└── 使用说明.txt
```

### 2. 第一次运行

1. 把整个 `BruteForceLab` 文件夹解压到一个**普通目录**（不要放 `C:\Program Files`，
   那里没有写权限，结果文件写不出来）。
2. 双击 `BruteForceLab.exe`。
3. 如果弹出 **“Windows 已保护你的电脑”** → 点 **“更多信息” → “仍要运行”**。
4. 如果杀软报毒并隔离了 exe：这是**未签名的口令测试工具**触发的启发式告警，
   不是真的病毒。把整个文件夹加入排除项即可，不建议关掉实时防护。

启动成功的标志：窗口标题是“登录口令测试工具 · 授权测试”，底部一排按钮可点。

### 3. 界面结构

**三个页签**

| 页签 | 放什么 |
| --- | --- |
| 基本设置 | 登录地址、字段名、字典、成功/失败判断 → 日常只填这里 |
| 高级选项 | 公网靶场开关、CSRF、附加表单字段、超时/间隔、结果文件路径 |
| 运行日志 | 进度条、实时日志、命中结果表（含“权限”列） |

**底部按钮（从左到右）**

| 按钮 | 作用 |
| --- | --- |
| 启动演示靶场 | 在 `127.0.0.1:8900` 起内置靶场（端口被占会自动换到 8901~8919） |
| 停止靶场 | 关掉内置靶场 |
| JSON 示例 | 自动填入 JSON 接口 + 复验 + 权限检测的示例配置 |
| 诊断接口 | 只探测目标是不是登录接口，不跑字典 |
| 开始测试 / 停止 | 开始枚举 / 立即停止（已命中的结果会保留） |

窗口内容比默认尺寸多时，右侧有滚动条，用鼠标滚轮也能滚。

### 4. 完整操作流程

1. **登录地址** 填完整 URL，例如 `http://127.0.0.1:8900/login`。
2. **字段名**默认 `username` / `password`；不对就按 F12 → Network → Form Data 改。
3. **字典**默认已内置（路径指向 `_internal\wordlists\`）；要换点“浏览…”。
4. **成功/失败判断** 至少填一项，最常用是“失败标志文本”，例如 `用户名或密码错误`。
5. 勾选 **“我确认：只测试我拥有，或已获得明确书面授权的系统”**。
6. 点 **“开始测试”**。默认会找完全部组合，命中的都进结果表并写入 `found.txt`。
7. 只想第一组就停：到“运行日志”页顶部取消勾选 **“找到后继续（列出全部）”**。

结果文件默认是 **exe 同目录的 `found.txt`**（可在高级选项改），每行 `用户名:密码`，
管理员账号行尾带 `  [admin]`；同一目录还会生成 `hits_debug.log`，记录每条命中的
HTTP 状态、最终 URL 和页面片段，用来复核真假。

### 5. 界面字段 ↔ 命令行参数对照

exe 和命令行是同一套逻辑，只是入口不同。想批量跑或写脚本时对照这张表：

| 界面字段 | 命令行参数 |
| --- | --- |
| 登录地址 | `--url` |
| 请求方式 POST/GET | `--method` |
| 用户名字段 / 密码字段 | `--user-field` / `--pass-field` |
| 失败标志文本 | `--fail-text` |
| 成功标志文本 | `--success-text` |
| 成功 URL 包含 | `--success-url` |
| 成功 JSON 字段 | `--success-json` |
| 成功 URL（复验） | `--verify-url` |
| 复验 JSON 字段 / 复验文本 | `--verify-json` / `--verify-text` |
| 管理员检测 URL / 管理员 JSON 字段 | `--admin-url` / `--admin-json` |
| 基线比对勾选框 | `--baseline` |
| CSRF 字段 / 页面地址 | `--csrf-field` / `--csrf-url` |
| 附加表单字段 | `--extra K=V`（可重复） |
| 超时 / 间隔 / 最大连续错误 | `--timeout` / `--delay` / `--max-errors` |
| 找到后继续 | `--all` |
| 结果文件 | `--out` |
| 允许公网目标 | `--allow-public` |
| （无界面） | `--diagnose`、`--quiet` |

### 6. 三个内置示例按钮

**启动演示靶场** —— 自动填好登录地址、失败标志、CSRF 字段，直接能跑。

**JSON 示例** —— 一键填成“登录接口成功失败都 200、靠复验 JSON 判定”的模式：

```
登录地址        http://127.0.0.1:8900/api/login
成功 JSON 字段  code=0
成功 URL（复验） http://127.0.0.1:8900/api/me
管理员检测 URL   http://127.0.0.1:8900/api/admin/users
管理员 JSON 字段 code=0
基线比对        已勾选
```

**诊断接口** —— 用三组错误凭据各打一次，输出状态码/字节数/sha1/Cookie/类型，
并给结论（是不是登录接口、是否在校验口令、是不是 JSONP）。

### 7. 自检：确认 exe 本身没坏

exe 支持两个隐藏参数。因为它带 `--windowed`（无控制台），**不能**用
`Start-Process -Wait`（会一直等下去），要用下面这种写法：

```powershell
# 启动内置靶场，各跑一次 HTML 和 JSON 场景的枚举
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = (Resolve-Path ".\BruteForceLab.exe").Path
$psi.Arguments = "--smoke-test"
$psi.UseShellExecute = $false
$p = [System.Diagnostics.Process]::Start($psi)
$p.WaitForExit(60000)
$p.ExitCode          # 0 = 通过
```

把 `--smoke-test` 换成 `--self-test` 则只检查界面能否创建、内置字典是否存在。

退出码含义：`0` 正常；`1`/`2` 有场景没命中或异常；`3` 靶场端口起不来。

### 8. 常见问题

| 现象 | 原因 / 处理 |
| --- | --- |
| 双击没反应、闪一下就退 | 多半是只拷了 exe，缺 `_internal`；重新解压整个文件夹 |
| 提示“无法写入结果文件” | 程序放在只读目录（如 `Program Files`），换到普通目录或改结果路径 |
| 靶场启动失败 | 8900~8919 都被占用；关掉占端口的程序，或重启后重试 |
| 字典显示 0 条 | `_internal\wordlists` 被删了，重新解压 |
| 中文显示成方块/乱码 | 系统缺少“微软雅黑”，或 exe 被改过名放在非 ASCII 路径；换到纯英文路径试试 |
| 点“开始测试”没反应 | 没勾底部的授权确认，会弹提示；或地址/字典校验没通过，看弹出的错误框 |
| 命中很多但登不进去 | 判据太弱，见下一节“命中但不能登录” |
| 杀软反复删 exe | 加文件夹排除；或改用源码运行（`python gui.py`） |

### 9. 升级 / 移动 / 卸载

- **升级**：用新 zip **整体覆盖**（先关掉正在运行的程序，否则文件被占用覆盖不了），
  不要只替换 exe——`_internal` 里的运行库要一起换。
- **移动**：整个文件夹一起移动，exe 不认绝对路径。
- **卸载**：删掉整个文件夹即可，不写注册表、不装服务、不留后台进程。
- 程序**不保存任何配置**：每次启动都是默认值，关掉即忘。

### 10. 版本与校验

当前版本对应源码里的这套判定逻辑（`bruteforce.py` + `gui.py`），exe 是同一份代码打包的。
需要核对手里的文件是不是最新，比对 SHA256：

```powershell
Get-FileHash .\BruteForceLab.exe -Algorithm SHA256
```

最新版哈希见构建输出；改了 `.py` 之后必须重新打包才会反映到 exe（见“重新打包 exe”一节）。

> 为什么是目录版而不是单文件 exe：单文件 exe 每次启动都要解压到 `%TEMP%`，
> 部分安全软件/受限环境会拦截解压；目录版启动更快，也更稳定。

### 命中但不能登录？先排除误报

只填“失败标志文本”时，验证码、限流、CSRF 错误页里也可能没有那句失败提示，
从而被误判为成功。建议：

1. **优先填“成功标志文本”**：登录后才出现的文字，例如“退出登录”、用户名、
   后台菜单名；或者填“成功 URL 包含”，例如 `/welcome`、`/dashboard`。
   填了成功标志后，工具只认它，不再用“失败标志不存在”兜底。
2. 查看结果文件旁的 **`hits_debug.log`**：每条命中都记录了 HTTP 状态、
   最终 URL 和页面内容片段。最终 URL 还是 `/login`、或页面含
   “验证码/错误/限流”，就是误报。
3. 工具遇到 `429`、验证码、账号锁定、CSRF 失败等页面会自动停止，避免继续误报。
4. 如果站点有风控，适当增加“间隔（秒）”，不要高频请求。
5. **最稳的两招**：填“成功 JSON 字段”（如 `code=0`），再填“成功 URL（复验）”
   （登录后才能访问的地址，如 `/user/info`）。工具命中后会带着 Cookie 再访问
   一次复验地址，被踢回登录页就判为失败，能压掉几乎所有假阳性。
   也可以勾选“命中后用随机凭据做基线比对”，把“永远返回同一页”的站点挡掉。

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
| `--success-json` | 响应 JSON 中 `KEY=VALUE` 成立 = 成功，如 `code=0`，支持 `a.b.c` 路径 |
| `--verify-url` | 成功 URL：登录后才会显示已登录的地址；填了它就以它的结果为准 |
| `--verify-json` | 成功 URL 返回的 JSON 里 `KEY=VALUE` 成立才算成功，如 `code=0` |
| `--verify-text` | 成功 URL 的响应里出现该文本才算成功（没填 `--verify-json` 时使用） |
| `--admin-url` | 权限检测地址（只有管理员能访问）；命中后据此标注账号权限 |
| `--admin-json` | 权限检测地址返回的 JSON 里该字段成立才算管理员，如 `code=0` |
| `--baseline` | 先用随机凭据采样失败页，与它完全相同的响应判为失败 |
| `--diagnose` | 只做接口体检，不跑字典：判断这个地址到底是不是登录接口 |
| `--csrf-field` | CSRF 隐藏字段名；设置后每次尝试前先 GET 页面取 token |
| `--csrf-required` | 要求页面必须有该字段；找不到就报错，而不是自动去掉 |
| `--csrf-url` | 获取 token 的页面地址；默认与 `--url` 相同 |
| `--extra K=V` | 附加固定字段，可重复，如 `--extra submit=登录` |
| `--delay` | 每次尝试间隔秒数，默认 0 |
| `--timeout` | 单次请求超时，默认 5 秒 |
| `--all` | 命中后继续，列出所有有效组合 |
| `--out` | 结果文件，默认 `found.txt` |
| `--quiet` | 只输出命中结果 |
| `--max-errors` | 连续网络错误达到该数就中止，默认 10 |
| `--allow-public` | 允许公网目标；仅在你已获书面授权时使用 |

判定顺序：先排除 401/403/404/5xx 与限流/验证码页 → 基线比对 → `--success-json` →
`--success-text` → `--success-url` → `--fail-text`；都没有时，兜底把“被重定向
离开登录路径”视为成功。最后如果给了 `--verify-url`，再做一次会话复验。

---

## 判定逻辑：为什么“匹配成功二字”不够用

很多站点对成功和失败**都返回 HTTP 200**，还有的只在弹窗里说一句“成功”。这时
按响应正文匹配文本会直接失效，甚至反过来制造假阳性（把失败页当成成功）。

本工具用三层判据，从弱到强：

| 层级 | 判据 | 适用场景 | 误报风险 |
| --- | --- | --- | --- |
| 1 | 文本（`--success-text` / `--fail-text`） | 传统表单，成功失败页面不同 | 高 |
| 2 | JSON 字段（`--success-json code=0`） | 前后端分离，成功失败都 200 | 低 |
| 3 | 会话复验（`--verify-url`） | 任何站点，命中后再访问鉴权页 | 极低 |
| 4 | 成功 URL 的 JSON（`--verify-url` + `--verify-json`） | **登录接口本身不返回 JSON**，登录后跳转页才返回 | 极低 |

第 4 层是第 3 层的强化版：判定**完全以成功 URL 返回的 JSON 为准**，登录接口
回什么都不重要。适合“登录 POST 只返回 HTML/302，登录后才有 `/api/me`”的站点。

```powershell
python bruteforce.py --url https://你的站/login \
    --users wordlists/users.txt --passwords wordlists/passwords.txt \
    --csrf-field csrf_token \
    --verify-url https://你的站/api/me \
    --verify-json code=0
```

流程：每次尝试 → POST 登录 → 带这一发的 Cookie GET `/api/me` →
`{"code":0}` 判成功，`{"code":401}` 判失败。

另外 `--baseline` 会先用随机凭据打一次，得到“必然失败”的响应指纹；候选响应与它
字节级相同就判为失败。这能压住“永远返回同一个页面”的站点。

靶场提供了三个对照场景：

| 页面 | 成功信号 | 演示什么 |
| --- | --- | --- |
| `/login` | 正文出现“登录成功” | 传统文本判据可用 |
| `/api/login` | 只有 `{"code":0}` | 正文没有“登录成功”，文本判据失效 |
| `/decoy/login` | 无（永远 200 + 成功页外观） | 复验/基线如何压住假阳性 |

`python test_detection.py` 会把上面六种组合全部跑一遍，用来验证判定逻辑没有退化。

---

## 接口体检：`--diagnose`

跑字典之前，先确认“这个地址到底是不是登录接口”。它用三组**风格完全不同**的
错误凭据各打一次，把响应摊开给你看：

```powershell
python bruteforce.py --url http://127.0.0.1:8900/api/login --diagnose
python bruteforce.py --url http://127.0.0.1:8900/decoy/login --diagnose
```

输出示例（诱饵页）：

```
[*] 体检目标：http://127.0.0.1:8900/decoy/login（POST）
    不存在用户  → HTTP 200，784 字节，sha1 5870bcf65f，Cookie 无，类型 text/html
    空密码    → HTTP 200，784 字节，sha1 5870bcf65f，Cookie 无，类型 text/html
    超长密码   → HTTP 200，784 字节，sha1 5870bcf65f，Cookie 无，类型 text/html
[!] 三组风格完全不同的凭据，响应却完全一致，且没有下发 Cookie、没有跳转，
    也没有任何失败提示。
    这通常意味着：该接口不校验口令（查询/状态类接口），或者它不是登录接口。
```

它会明确指出的几种情况：

| 体检结论 | 含义 |
| --- | --- |
| 响应里出现了失败提示 | 服务端确实在校验口令，可以继续 |
| 三组响应完全一致、无 Cookie、无跳转、无失败提示 | 该接口很可能不校验口令，跑字典没意义 |
| 响应是 JSONP 包裹 | `--success-json` 会失效；且多半是查询接口 |
| 返回带密码框的登录页 HTML | 你把“页面地址”当成了“接口地址” |

**注意**：体检不是判决。错误凭据的响应本来就可能完全一致，“一致”不等于接口
没校验口令——最终要靠正确口令或会话复验确认。体检的作用是把证据摆出来，
让你少跑几千次无意义的请求。

图形界面里对应底部 **「诊断接口」** 按钮，结论直接打在“运行日志”页。

---

## 权限识别：命中的账号是不是管理员

口令对了，只说明**认证**通过，不代表**授权**到位。同一个站点里，普通用户和
管理员能用同一套登录接口，区别只在于登录后能访问什么。

填一个“只有管理员能看”的地址，工具会在每次命中后用**那一发的会话**去访问它，
据此标注权限：

```powershell
python bruteforce.py --url http://127.0.0.1:8900/login \
    --users wordlists/users.txt --passwords wordlists/passwords.txt \
    --csrf-field csrf_token --fail-text "用户名或密码错误" \
    --admin-url http://127.0.0.1:8900/api/admin/users \
    --admin-json code=0 --all
```

输出：

```
[+] 命中: admin:admin123  (HTTP 200)  [管理员]
[+] 命中: alice:Summer2024!  (HTTP 200)  [管理员]
[+] 命中: bob:password  (HTTP 200)
[+] 命中: test:test  (HTTP 200)

[*] 有效组合 4 组，其中管理员 2 组，已写入 found.txt
```

`found.txt` 里管理员那几行带 `[admin]` 后缀：

```
admin:admin123  [admin]
alice:Summer2024!  [admin]
bob:password
test:test
```

两种判定方式：

| 方式 | 条件 | 适用 |
| --- | --- | --- |
| 看状态码 | 访问管理地址不是 4xx/5xx 就算管理员 | 普通用户被 403 拦截的站点 |
| 看 JSON | 填 `--admin-json code=0`，字段成立才算 | 管理接口对谁都 200、靠 code 区分 |

图形界面里对应「管理员检测 URL」和「管理员 JSON 字段」，命中结果表多一列「权限」。

靶场里 `admin`、`alice` 是管理员，`bob`、`test` 是普通用户——同样能登录，
但后两个访问 `/api/admin/users` 会拿到 403。这就是“认证 ≠ 授权”的最小演示。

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

改完 `.py` 之后必须重新打包，exe 才会带上新逻辑：

```powershell
python -m pip install pyinstaller -i https://mirrors.aliyun.com/pypi/simple/
python -m PyInstaller --noconfirm BruteForceLab.spec
```

用仓库里的 `BruteForceLab.spec`，不要手敲参数——spec 里已经定死了：
入口 `gui.py`、`--onedir`、`--windowed`、把 `wordlists` 打进包、
以及 **`upx=False`**（UPX 压缩过的无签名 exe 更容易被杀软启发式误报）。

打包完成后：

```powershell
# 1) 自检
#    （用第 7 节那段 .NET 写法跑 --smoke-test，退出码应为 0）
# 2) 覆盖发布目录（先关掉正在运行的程序）
Copy-Item .\dist\BruteForceLab\_internal .\BruteForceLab_win64\BruteForceLab\ -Recurse -Force
Copy-Item .\dist\BruteForceLab\BruteForceLab.exe .\BruteForceLab_win64\BruteForceLab\ -Force
# 3) 重新打包分发 zip
Compress-Archive -Path .\BruteForceLab_win64\BruteForceLab -DestinationPath .\BruteForceLab_win64.zip -Force
```

> 覆盖前一定要关掉正在运行的 `BruteForceLab.exe`，否则 `_internal` 里的 DLL
> 被占用，复制会报“文件正由另一进程使用”。

产物在 `dist/BruteForceLab/`。用目录版而不是 `--onefile`：单文件 exe 每次启动
都要解压到 `%TEMP%`，在部分安全软件或受限环境里会被拦截。

---

## 说明

- 工具是**单线程**的，故意不追求极限速度；本地测试足够，也避免把自己的靶场打挂。
- 每次尝试都会**清空 Cookie**（干净会话）：否则某一组登录成功后，同一个会话会让
  后续所有组合都带着“已登录”状态，导致整片误判成命中。
- 每次运行会清空 `found.txt` 再写入，避免旧结果混淆。
- 默认端口是 `8900`；若被占用，用 `--port` 换一个（如 `python run_demo.py --port 8901`）。
- 仅用于学习“暴力破解为什么危险、该怎么防”，请勿用于未授权系统。
