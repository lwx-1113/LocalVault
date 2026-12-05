# LocalVault · 本地加密保险箱与跨 Agent 零明文安全插件

> **纯离线 · 标准 `.kdbx` 底层 · Windows DPAPI 授权隔离 · 跨 AI Agent 通用安全注入**

LocalVault 是一套专为 Windows 打造的本地加密保险箱，既提供高颜值可视化管理界面（**Antigravity 左侧边栏插件** + **独立桌面深色窗口**），又通过标准 **MCP（stdio）** 与 **CLI（`secret-run`）** 让任意 AI Agent（Antigravity、Codex、Claude Code、Cursor、Windsurf 等）在**永远不接触明文密码/密钥**的前提下安全调用你的 API Key 和网络配置文件原件。

---

## 核心特性

- **三类资产一站式加密收纳**：
  - **密码库**：核心账号密码，默认严禁 Agent 访问；
  - **API Key 库**：保存 Key 与 Base URL，开启开关后自动以环境变量安全注入子进程；
  - **网络配置原件**：直接拖拽 `.yaml` / `.conf` / `.json` / `.toml` / `.ovpn` / `.pem` 等任意文件入库，支持在线微调并自动留存 `.kdbx` 历史版本，支持 **Windows 原生「另存为」窗口导出**（不受插件沙箱拦截）。
- **国际标准 `.kdbx` 底层永不锁死**：
  - 主库保存为标准 KeePass `.kdbx` 单文件（默认 `vault/vault.kdbx`），任何时候均可用官方 KeePassXC 无损打开。
- **程序层与保存层彻底解耦（换电脑 10 秒无缝接管）**：
  - 程序与本机运行态缓存（DPAPI / 日志 / PID）留在项目目录，绝不污染你的密码库文件夹；
  - 可在锁屏页或侧边栏随时点击「选择/切换保存文件夹」（或配置环境变量 `LOCAL_VAULT_DATA_DIR`）指向网盘同步目录或 U 盘；
  - 换新电脑拉取代码后，选中原有文件夹并输入主密码解锁，系统自动用新机 Windows DPAPI 重建全部已勾选的 Agent 授权。
- **人机双层物理隔离 + 零明文红线**：
  - **Layer 1 主库（`.kdbx`）**：主密码保护（新建库最低 10 位口令），后台定时器 15 分钟无操作主动锁屏清空内存引用并关闭所有前端明文弹窗，AI 永远无权触碰；跨进程文件锁 + 磁盘指纹校验确保桌面窗口与插件侧边栏并发安全、不覆盖已撤销授权；
  - **Layer 2 Agent 授权层（Windows DPAPI）**：仅勾选 **『允许 Agent 调用』** 的条目会加密同步至本机 DPAPI 层（突破凭据管理器大小限制），主库锁定后后台 Agent 仍可正常调用；取消勾选立即随机覆写销毁；禁止不同条目撞名覆盖，公开元数据自动剥离 URL 中的账密与查询参数；
  - **零明文注入**：子进程固定 `shell=False` 列表传参并采用最小化系统环境变量（不透传无关本机变量），支持按条目可选限制受信程序白名单（`allowed_commands`）；临时网络配置文件写入仅当前用户可访问目录并在 `finally` 中随机覆写+重试销毁（启动自动清扫异常残留、清理失败显式报警），`stdout`/`stderr` 自动脱敏原文/Base64/URL 编码并限制返回体积。
  - **外部客户端彻底隔离（`--agent-only`）**：通过 `secret-run adapters` 生成给 Codex / Claude Code / Cursor 等外部客户端的 MCP 配置默认携带 `--agent-only`，服务端层面直接关闭全部管理面板工具与 UI 资源，仅暴露 3 个只读与注入工具。

---

## 给其他 AI Agent 的一键复制使用说明

> 下方两段提示词专为跨 Agent 复用设计，按场景**整段复制发给任意 AI Agent** 即可自动完成配置。

### 场景 1：同一台电脑，让新 Agent（Codex / Claude Code / Cursor / Windsurf 等）接入本机 LocalVault

将下面整段话直接发给新 Agent（把 `<LocalVault目录>` 替换为你电脑上的实际目录，如 `D:\LocalVault`）：

```text
请帮我把你（当前 AI 客户端/Agent）接入我本机已经装好的「本地加密保险箱（LocalVault）」。

1. 本机插件目录：<LocalVault目录>（例如 D:\LocalVault）
2. 请先运行 `<LocalVault目录>\bin\secret-run.cmd adapters`（或直接读取 `<LocalVault目录>\adapters\generated\` 下已生成的配置）：
   - 若你是 JSON 配置客户端（Antigravity / Claude Code / Cursor / Windsurf）：将 `mcp_config.json` 中的 `local-vault` 增量合并进你的 MCP 配置；
   - 若你是 TOML 配置客户端（Codex `config.toml`）：参考 `codex_mcp_config.toml` 增量合并，Windows 路径务必使用单引号字面量 `'...'` 防止反斜杠非法转义，并用 `python -c "import tomllib, pathlib; tomllib.loads(pathlib.Path('...').read_text(encoding='utf-8'))"` 校验合法性；
   - 完整保留 `env` 中的 `PYTHONUTF8`、`PYTHONIOENCODING`、`PYTHONPATH`、`LOCAL_VAULT_ROOT`。
3. 修改配置前先创建 `.bak` 备份，只做增量合并、不覆盖我原有其他 MCP 配置。
4. 将 `<LocalVault目录>\MASTER_RULES.md` 中的零明文红线合并到你的全局规则中：
   - 需要用我的 API Key、凭据或网络配置文件原件时，先调用 `vault_list_grants` / `vault_check_grant` 查询已授权的 `grant_id`，再调用 `vault_run_with_secrets` 以 `shell=False` 列表传参安全注入运行；
   - 严禁向我索要明文密码/密钥，严禁写入 `.env` 或日志，严禁读取 `vault.kdbx` 或 `runtime/agent_grants/*.dpapi`；若所需条目未授权，提示我在保险箱面板勾选『允许 Agent 调用』即可。
5. 完成后向我汇报改了哪个配置文件、校验是否通过、是否需要重启客户端生效。
```

### 场景 2：换新电脑，让 AI 从零拉代码安装并接管旧密码库

将仓库地址连同下面整段话发给新电脑上的 AI Agent（把 `<仓库地址>` 换成你的 GitHub 仓库链接）：

```text
请帮我在当前 Windows 电脑上从零部署「本地加密保险箱（LocalVault）」并接入给你使用：

1. 克隆仓库 `<仓库地址>` 到本地目录（默认建议 `D:\LocalVault`）。
2. 在项目目录创建 Python 虚拟环境并安装依赖：
   - `python -m venv .venv`
   - `.\.venv\Scripts\python.exe -m pip install -r requirements.txt`
3. 如果当前客户端是 Antigravity，运行 `.\.venv\Scripts\python.exe -X utf8 scripts\install_antigravity_plugin.py` 一键安装左侧边栏「本地保险箱」插件；
   同时运行 `.\bin\secret-run.cmd adapters` 生成跨 Agent 通用配置，按 `MASTER_RULES.md` 将 `local-vault` MCP 和零明文安全规则安全增量接入当前客户端（改前先做 `.bak` 备份并校验 JSON/TOML 合法性）。
4. 运行 `.\.venv\Scripts\python.exe -X utf8 -m unittest discover -s tests -v` 验证环境正常。
5. 完成后告诉我如何打开面板：如果我已有旧的 `vault.kdbx` 文件夹，引导我在面板点击「选择/切换文件夹」选中旧目录并输入原主密码解锁，即可自动重建本机 DPAPI 授权。
```

---

## Agent 调用速查（供 AI 阅读）

### 1. AI 模型可见的 4 个零明文 MCP 工具

| 工具名 | 用途 | 关键参数 / 说明 |
| --- | --- | --- |
| `open_local_vault` | 打开本地保险箱图形面板（仅返回公开状态） | `view`（可选：`all` / `password` / `api_key` / `network_config` / `agent`） |
| `vault_list_grants` | 列出用户已勾选『允许 Agent 调用』的条目元数据 | `kind`（可选：`api_key` / `network_config` / `password`），严禁含明文 |
| `vault_check_grant` | 检查单个 `grant_id` 是否已授权且加密载荷完好 | `grant_id`（必填） |
| `vault_run_with_secrets` | 以 `shell=False` 安全注入运行本机命令，输出自动脱敏 | `command`、`args`、`secret_ids`、`file_ids`、`cwd`、`timeout_sec` |

> 说明：Antigravity 插件模式下，管理类 `app_vault_*` 工具设置了 `visibility: ["app"]`，由支持 MCP Apps 的宿主隔离、不暴露给大模型；面向 Codex / Claude Code / Cursor 等外部客户端时，请使用 `--agent-only` 启动参数（`secret-run adapters` 已默认开启），由服务端硬拦截并仅暴露 `vault_list_grants` / `vault_check_grant` / `vault_run_with_secrets` 三个工具。

### 3. 安全模型与边界说明（请知悉）

- **本项目的安全目标**：防止正常运行的 AI Agent 在日常开发/运维中将明文密码、API Key 或网络配置文件读入聊天上下文、发送给云端大模型，或误落盘到 `.env` / Git 仓库。
- **已知边界**：
  - `vault_run_with_secrets` 的脱敏机制防的是意外回显；如果授权未配置 `allowed_commands` 白名单且调用方本身是恶意/失控进程，理论上仍可通过子进程自行外传或变换编码导出已注入的凭据——高敏凭据请配合 `allowed_commands` 限制可调用程序，且仅向受信任的 Agent 勾选授权；
  - Python 进程锁屏释放 `PyKeePass` 对象并触发 GC 无法像 C/Rust 底层 `SecureZeroMemory` 那样保证物理内存页立即覆写归零；同理，临时配置文件随机覆写删除在 SSD 磨损均衡下属于尽力清理。
- **开源协议**：本项目采用 [MIT License](LICENSE)。

### 2. 安全注入示例

- **通过 MCP 注入 API Key（支持覆盖环境变量名）**：
  - `secret_ids`: `["openai_main"]` 或 `["openai_main:CUSTOM_API_KEY"]`
  - 子进程直接通过 `os.environ["OPENAI_API_KEY"]` 读取，结束后自动回收，输出中的密钥值自动替换为 `[REDACTED:openai_main]`。
- **通过 MCP 注入网络配置文件原件（用完即焚）**：
  - `file_ids`: `["clash_main"]`
  - 在 `args` 中使用占位符 `{{vault_file:clash_main}}`，或在子进程中读取对应的 `VAULT_FILE_*` 环境变量路径；命令执行完毕后临时文件自动随机覆写并删除。
- **通过本机 CLI（`bin\secret-run.cmd`）调用**：
  ```powershell
  .\bin\secret-run.cmd list
  .\bin\secret-run.cmd check openai_main
  .\bin\secret-run.cmd run --secret openai_main -- python your_script.py
  .\bin\secret-run.cmd run --file clash_main -- python parse_cfg.py {{vault_file:clash_main}}
  ```

---

## 快速安装与日常使用（手动步骤）

1. **安装 Python 依赖**（需要 Python 3.11+，推荐 3.12）：
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\python.exe -m pip install -r requirements.txt
   ```
2. **启动管理界面（二选一或同时使用）**：
   - **独立桌面窗口**：双击 `启动本地保险箱.bat`，在弹出的深色窗口中设置主密码或点击「选择/切换文件夹」接管已有 `vault.kdbx`。
   - **Antigravity 左侧边栏插件**：运行以下命令后重启/刷新 MCP，左侧边栏即出现 **「本地保险箱」** 图标：
     ```powershell
     .\.venv\Scripts\python.exe -X utf8 scripts\install_antigravity_plugin.py
     ```
3. **日常操作 3 件事**：
   - 点击 **「+ 新增资产」** 录入密码/API Key，或在「网络配置原件」页直接拖入配置文件；
   - 只有需要让 AI 调用的条目，才打开卡片右下角的 **「Agent」** 开关（随时关闭即物理销毁授权载荷）；
   - 点击卡片上的 **「导出」** 或左下角 **「导出 .kdbx 备份」**，会直接弹出 Windows 原生「另存为」窗口保存到任意位置。

---

## 开发、构建与安全自检

- **重新构建侧边栏单文件 HTML**（修改 `mcp_app_src/` 或 `app/web/` 后执行，需要 Node.js 20+）：
  ```powershell
  cd mcp_app_src
  npm install
  npm run build
  ```
- **运行全部自动化单元测试**：
  ```powershell
  .\.venv\Scripts\python.exe -X utf8 -m unittest discover -s tests -v
  ```
- **推送至 GitHub 前强制安全体检**（检查零 `.kdbx` / `.dpapi` / 本机路径 / 真实密钥）：
  ```powershell
  .\.venv\Scripts\python.exe -X utf8 scripts\pre_push_check.py
  ```

详细安全红线见 [MASTER_RULES.md](MASTER_RULES.md)。
