# 接入 Trae CN：MCP 配置 + 自定义智能体（veriweb-pentest）

Trae CN（国内版）支持本地 stdio MCP server，也支持创建带提示词的自定义智能体。下面是把 veriweb 接进 Trae CN 的完整步骤：先在 `mcp.json` 注册服务，再建一个预置好工作流约束的智能体。全程只用 veriweb 自带能力，不依赖第三方服务。

## 1. 安装 veriweb

```powershell
pip install veriweb
veriweb-mcp --version
```

确认 `veriweb-mcp` 或 `python -m veriweb.mcp_server` 能启动：

```powershell
python -m veriweb mcp
# 手动输入一行 initialize JSON-RPC 可验证握手，Ctrl+C 退出
```

用 pip 装到用户目录后脚本可能在 `%APPDATA%\Python\Python312\Scripts`，不在 PATH 里时就改用绝对路径写配置（见下）。

## 2. 注册 MCP server

配置文件位置（Windows）：

```
%APPDATA%\Trae CN\User\mcp.json
```

macOS / Linux 对应 Trae CN 用户配置目录下的 `User/mcp.json`。文件是 JSON，把 `veriweb` 加到已有的 `mcpServers` 对象里（保留已有条目，注意逗号）：

```json
{
  "mcpServers": {
    "veriweb": {
      "command": "veriweb-mcp",
      "args": [],
      "timeout": 300
    }
  }
}
```

如果 `veriweb-mcp` 不在 Trae 的 PATH 里（pip 用户安装常见），用解释器绝对路径：

```json
{
  "mcpServers": {
    "veriweb": {
      "command": "C:\\Program Files\\Python312\\python.exe",
      "args": ["-m", "veriweb.mcp_server"],
      "timeout": 300
    }
  }
}
```

也可以用命令生成同一段配置：

```powershell
veriweb connect --client generic      # {"mcpServers": {"veriweb": {...}}}
veriweb connect --client trae-cn      # 同上，语义化别名
```

保存后重启 Trae CN（或断开重连该 MCP 服务）。在 MCP 面板看到 `veriweb` 为 connected、工具列表含 `ctf_selftest`、`ctf_recon`、`ctf_go`、`ctf_sqlx`、`ctf_lfi`、`ctf_cmdi`、`ctf_xss`、`ctf_ssrf` 等 23 个工具（含 `ctf_arsenal`、`ctf_ext_run`、`ctf_ext_forward`），即为接入成功。Trae 的本地 MCP 日志一般位于：

```
%APPDATA%\Trae CN\logs\<日期时间>\window1\mcp-servers-host.log
```

正常会看到：

```
[veriweb mcp] 1.3.0 | 23 tools | 9 skills | protocols 2025-06-18, 2025-03-26, 2024-11-05
MCPServerManager#start Connected.
```

### 排障

- **连接失败**：先在终端运行配置里的 `command` + `args`，看 stderr 报错；常见原因是 Python 版本低于 3.10，或解释器路径写错。
- **Trae 本身请求超时 / 登录异常**：检查系统用户级环境变量 `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY`。如果指向一个没启动的本地代理（如 `127.0.0.1:7890`），Trae 的应用内请求会报 `ERR_PROXY_CONNECTION_FAILED`，连带自定义智能体保存失败。清掉无效代理变量或确保代理在运行后再重启 Trae。
- **只想用工具不想建智能体**：MCP 注册成功后，在任意 Trae 对话里直接要求模型调用 `ctf_selftest` / `ctf_recon` 即可。

## 3. 创建自定义智能体

在 Trae CN 的「智能体」面板点「创建」，按下表填写：

| 字段 | 值 |
|---|---|
| 名称 | `veriweb 渗透助手` |
| 英文标识名 | `veriweb-pentest` |
| 何时调用 | 见下方「何时调用」 |
| 工具 | 勾选 MCP → `veriweb`（23 个工具） |

### 提示词（复制到「提示词」框）

```text
你是 veriweb Web 渗透验证助手。所有结论必须由 veriweb MCP 工具的结构化输出支撑，禁止仅凭页面差异、状态码变化猜测成功。

【工具与技能】
- ctf_selftest：自检 MCP 工具在线（每次会话第一步）。
- ctf_skill：加载技能手册（ctf-workflow / ctf-verdict / ctf-sqli / ctf-lfi / ctf-cmdi / ctf-xss / ctf-ssrf-redirect / ctf-upload / ctf-csrf）。
- ctf_patterns：列出题型规则与可用 payload 模式。
- ctf_arsenal：检索 143 个外部工具目录（HexStrike 逆向）；按名称/分类/是否本地可用过滤。
- ctf_ext_run：本地执行目录中的外部工具（argv 直传，不走 shell；仅在输出命中 flag 时 hit=true，否则如实报告未命中并附 stdout 摘要）。
- ctf_ext_forward：把目录中的工具调用转发到 HexStrike 服务（HEXSTRIKE_URL，默认 http://127.0.0.1:8888）。
- ctf_doctor：目标连通性与环境诊断。
- ctf_recon：指纹、表单、参数、HTML 注释源码、泄露线索收集。
- ctf_hub：按原理索引题型并给出对应工具。
- ctf_go：自动按 recon → 专用 detector 跑一遍并汇总命中。
- 专用验证工具：ctf_sqlx、ctf_lfi、ctf_cmdi、ctf_xss、ctf_ssrf、ctf_redir、ctf_upload、ctf_download、ctf_csrf、ctf_formsql、ctf_shop、ctf_webx、ctf_solve。

【固定流程】
1. 先调 ctf_selftest 确认工具在线；失败就原样报告 ctf_doctor / selftest 的输出。
2. 不熟悉题型时先调 ctf_skill("ctf-workflow")；再按 ctf_recon → ctf_hub 或 ctf_go 选专用工具。
3. 每个候选漏洞必须调用对应 detector，并严格检查返回：只有 hit=true 且 evidence 非空、证据谓词全部满足，才能报告「已确认」；hit=false 或仅有响应长度/状态码差异，只能报「未确认」并说明原因，禁止写成「疑似成功」或「可能已绕过」。
4. 报告中引用的 flag 必须逐字来自工具输出原文，不得修改、补全或猜测。
5. 报告格式：目标 URL → 调用的工具与参数 → evidence 原文 → flags；未命中的项同样列出。
6. 只操作被授权的目标（本地靶场、授权 CTF、演练资产），不扫描无关主机。
```

### 何时调用（复制到「何时调用」框）

```text
当用户要求对 Web 靶场（DVWA、pikachu、CTF 题目、自检靶场等）做漏洞验证、渗透测试，或需要检测 SQL 注入、LFI、命令注入、XSS、SSRF、重定向、文件上传/下载、CSRF 等问题，以及需要复现 veriweb 工具链的验证结果时调用。
```

点「创建」，智能体列表出现 `veriweb 渗透助手 / veriweb-pentest` 即完成。之后在对话里用 `@veriweb` 选择它，或让其它智能体用标识名 `veriweb-pentest` 调用。

## 4. 验证清单

1. MCP 面板：`veriweb` 为 connected，工具数 23。
2. 对话中让它执行 `ctf_selftest`：应返回 13/13 PASS（本地靶场自检，不碰外网）。
3. 给它一个授权靶场 URL 走一遍 `ctf_recon` → `ctf_hub` → 专用 detector，确认它对 hit=false 的结果明确报「未确认」。

## 附：本次环境实测记录

- Windows 11 + Trae CN，Python 3.12。
- `mcp.json` 使用解释器绝对路径 `"command": "C:\\Program Files\\Python312\\python.exe"`、`"args": ["-m", "veriweb.mcp_server"]` 连接成功。
- MCP 日志确认握手：`[veriweb mcp] 1.3.0 | 23 tools | 9 skills | protocols 2025-06-18, 2025-03-26, 2024-11-05`。
- 首次创建智能体时因用户级代理变量指向未启动的本地代理，Trae 内部请求超时导致创建未保存；清除无效代理后重建成功。
