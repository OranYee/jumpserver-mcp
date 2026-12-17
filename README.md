# jumpserver-mcp

轻量级 **JumpServer v5 MCP Server**（Model Context Protocol），让支持 MCP 的 AI Agent（Antigravity、Claude Code、Cursor、VS Code Copilot 等）安全、实时地发现并操作你在 JumpServer 中有权限的 **Linux 与 Windows Server** 主机。

## 核心特性

- **实时资产同步（零静态清单）**：直接调用 JumpServer `/api/v1/perms/users/self/assets/` 查询当前账号被授权的主机、平台、协议与系统账号，无需在本地额外维护 server list。
- **动态 Connection Token 鉴权**：纯标准库 HMAC-SHA256 HTTP Signature（AK/SK）签名，按需向 `/api/v1/authentication/connection-token/` 申请一次性连接令牌，通过 KoKo（默认 `2222` 端口）连接目标主机，全程不暴露服务器明文密码/私钥并保留堡垒机完整审计。
- **Linux & Windows Server 双平台支持**：
  - Linux / Windows OpenSSH Server：自动走 `ssh` 协议执行命令，并支持 SFTP 上传/下载文件。
  - Windows Server（JumpServer v5.1+ KoKo）：未启用 `ssh` 时自动切换 `winrm` 协议，通过 KoKo 执行 PowerShell 命令。
  - 仅配置 `rdp` 的资产会自动返回明确提示。
- **中文编码兼容**：输出优先按 UTF-8 解码，遇到中文 Windows CMD/PowerShell 的 GBK/GB18030 输出自动回退解码，防止乱码。
- **会话复用 + 断线自动重连**：同一主机、账号、协议复用活跃会话并开启 30s KeepAlive；若因 JumpServer 空闲超时或最长在线时长断连，自动申请新 Token 重连。
- **本地安全护栏**：AK/SK 仅存于本地环境变量或 `.env` 中，不进入模型上下文；默认拦截常见 Linux/Windows 破坏性命令（如 `rm -rf /`、`mkfs`、`Format-Volume`、`Restart-Computer`、`diskpart` 等），并与 JumpServer 服务端命令过滤（ACL）配合生效。

---

## 目录内容

```text
jumpserver-mcp/
├── pyproject.toml      # 项目依赖定义（httpx, mcp>=2.0, paramiko）
├── server.py           # MCP Server 主入口（stdio，基于 MCP SDK 2.x）
├── jms_client.py       # JumpServer v5 /api/v1 客户端（AK/SK 签名 + 资产/账号/协议解析）
├── ssh_pool.py         # KoKo SSH / WinRM / SFTP 连接池、编码兼容与安全护栏
├── test_connection.py  # 连通性与端到端自检脚本
├── .env.example        # 环境变量模板（不含真实凭据）
├── .gitignore          # 忽略 .env / .venv 等本地敏感或构建文件
└── README.md
```

---

## 暴露的 MCP 工具

| 工具名 | 说明 |
| :--- | :--- |
| `jms_list_nodes` | 查询当前账号有权限的资产分组/节点树 |
| `jms_list_assets` | 实时查询授权资产（返回平台与可用协议，支持按主机名/IP/备注模糊搜索及按节点筛选） |
| `jms_get_asset_accounts` | 查看指定主机的平台、授权系统账号和可用协议 |
| `jms_exec_command` | 通过 KoKo 执行远程命令（自动选择 `ssh` 或 `winrm`，支持传 UUID / 主机名 / IP） |
| `jms_upload_file` | 通过 KoKo SFTP 上传本地文件到远程主机（需目标资产启用 `ssh`） |
| `jms_download_file` | 通过 KoKo SFTP 下载远程主机文件到本地（需目标资产启用 `ssh`） |
| `jms_list_sessions` | 查看当前缓存的活跃会话（含平台与协议信息） |
| `jms_close_session` | 主动关闭指定或全部缓存会话 |

---

## 快速开始

### 1. 环境准备

安装 [uv](https://docs.astral.sh/uv/)（自动管理 Python 3.10+ 与虚拟环境）：

```powershell
# Windows (PowerShell)
powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"
```

```bash
# macOS / Linux
curl -LsSf https://astral.sh/uv/install.sh | sh
```

进入项目目录安装依赖：

```bash
cd /path/to/jumpserver-mcp
uv sync
```

### 2. 配置 JumpServer 凭据

1. 登录 JumpServer v5 Web 控制台，进入 **个人中心（Profile）→ API Key（Access Key）** 创建一组 AK/SK。
2. 复制 `.env.example` 为 `.env` 并填写配置：

```bash
cp .env.example .env
```

常用环境变量说明：

| 变量名 | 必填 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `JMS_URL` | 是 | - | JumpServer 地址（不带末尾 `/`） |
| `JMS_ACCESS_KEY_ID` | 是* | - | 个人中心创建的 Access Key ID |
| `JMS_ACCESS_KEY_SECRET` | 是* | - | 个人中心创建的 Access Key Secret |
| `JMS_TOKEN` | 否* | - | 备用 Bearer Token（与 AK/SK 二选一） |
| `JMS_ORG_ID` | 否 | `00000000-0000-0000-0000-000000000002` | 组织 UUID（多组织环境按需修改） |
| `JMS_KOKO_HOST` | 否 | 取 `JMS_URL` 主机名 | KoKo 网关域名或 IP |
| `JMS_KOKO_PORT` | 否 | `2222` | KoKo SSH 端口 |
| `JMS_VERIFY_SSL` | 否 | `true` | 内网自签名证书设为 `false` |
| `JMS_BLOCK_DANGEROUS_COMMANDS` | 否 | `true` | 是否开启本地高危破坏性命令拦截 |
| `JMS_DEFAULT_ACCOUNT` | 否 | - | 全局默认登录账号（支持逗号/分号分隔优先级列表，如 `ops,root`） |
| `JMS_ASSET_ACCOUNTS` | 否 | - | 按资产指定登录账号（支持 `主机名=账号;IP=账号` 或 JSON 对象 `{"HOST":"USER"}`） |

> **账号解析优先级**：工具显式传入 `account` > `JMS_ASSET_ACCOUNTS`（按资产 ID/主机名/IP 精确指定） > `JMS_DEFAULT_ACCOUNT`（全局候选优先级列表） > 唯一非 `@INPUT` 托管账号。可在 `.env` 或 MCP 客户端配置的 `env` 字段中设置（MCP `env` 优先级高于 `.env`）。

### 3. 运行自检

验证 API 鉴权并拉取授权资产列表：

```bash
uv run test_connection.py
```

验证端到端 Connection Token + KoKo 执行（支持 Linux 与 Windows Server）：

```bash
uv run test_connection.py --asset <主机名或IP>
# 如需显式指定协议：
uv run test_connection.py --asset <主机名或IP> --protocol winrm
```

---

## 接入 MCP 客户端

> 说明：`server.py` 会自动读取同目录下的 `.env`，因此各客户端配置中无需写入明文密钥；如需覆盖，也可以在客户端配置的 `env` 字段中传入环境变量。

### 通用 Stdio 启动方式

```json
{
  "mcpServers": {
    "jumpserver": {
      "command": "uv",
      "args": ["--directory", "/path/to/jumpserver-mcp", "run", "server.py"]
    }
  }
}
```

> 若已完成 `uv sync`，也可以直接使用虚拟环境内的 Python 启动以获得最快启动速度（例如 Windows 下 `"command": "C:/jumpserver-mcp/.venv/Scripts/python.exe"`, `"args": ["C:/jumpserver-mcp/server.py"]`）。

### 各客户端配置位置

- **Antigravity**：
  - 全局：`~/.gemini/config/mcp_config.json`
  - 工作区级：`<workspace>/.agents/plugins/jumpserver/mcp_config.json`（配套 `plugin.json`）
- **Claude Code**：
  - 全局：`claude mcp add --scope user jumpserver -- uv --directory /path/to/jumpserver-mcp run server.py`
  - 工作区级：`<workspace>/.mcp.json`
- **Cursor**：全局 `~/.cursor/mcp.json` 或工作区 `<workspace>/.cursor/mcp.json`
- **VS Code (Copilot)**：`<workspace>/.vscode/mcp.json`（外层键名为 `servers` 且需加 `"type": "stdio"`）

---

## 常见问题

1. **内网自签名证书报错**：在 `.env` 中设置 `JMS_VERIFY_SSL=false`。
2. **返回资产列表为空**：多组织部署下，把 `JMS_ORG_ID` 设为目标组织 UUID（可在浏览器 DevTools 的 `X-JMS-ORG` 请求头查看）。
3. **Windows Server 提示仅开放 RDP**：RDP 无法走 KoKo 命令行通道，请在目标主机启用 OpenSSH Server（推荐，支持 SFTP）或 WinRM，并在 JumpServer 资产中配置对应协议。
4. **申请 Connection Token 失败 / 403**：确认该资产未触发必须人工审批的登录复核 ACL，且 AK/SK 所属账号拥有对应协议的连接权限。
5. **移动项目目录后启动报错**：删除旧 `.venv` 后重新执行 `uv sync` 即可。
