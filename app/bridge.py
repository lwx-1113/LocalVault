"""跨 Agent 通用适配器生成器：生成 UTF-8 兼容 MCP JSON、Codex TOML（强校验）与万能接入提示词。"""

from __future__ import annotations

import json
import sys
import tomllib
from pathlib import Path
from typing import Any

from .config import VaultPaths, atomic_write_text, ensure_dirs


def format_toml_string(value: str) -> str:
    """
    安全序列化 TOML 字符串：
    - 无单引号及控制字符时优先使用 TOML 单引号字面量 '...'，避免 Windows 反斜杠触发非法转义；
    - 否则使用双引号并严格转义反斜杠、双引号与常见控制字符。
    """
    text = str(value)
    if "'" not in text and not any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text):
        return f"'{text}'"
    escaped = (
        text.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\b", "\\b")
        .replace("\t", "\\t")
        .replace("\n", "\\n")
        .replace("\f", "\\f")
        .replace("\r", "\\r")
    )
    return f'"{escaped}"'


class AgentBridge:
    """生成可直接合并到 Antigravity / Codex / Claude Code / Cursor 等客户端的通用配置与引导词。"""

    def __init__(self, paths: VaultPaths) -> None:
        self.paths = paths

    def _resolve_python_exe(self) -> str:
        venv_py = self.paths.root / ".venv" / "Scripts" / "python.exe"
        if venv_py.exists():
            return str(venv_py)
        return sys.executable or "python"

    def generate_configs(self, write_files: bool = True) -> dict[str, Any]:
        ensure_dirs(self.paths)
        root_str = str(self.paths.root)
        python_exe = self._resolve_python_exe()
        cli_cmd = str(self.paths.root / "bin" / "secret-run.cmd")

        mcp_stdio_entry = {
            "command": python_exe,
            "args": ["-X", "utf8", "-m", "app.mcp_stdio", "--root", root_str, "--agent-only"],
            "env": {
                "PYTHONUTF8": "1",
                "PYTHONIOENCODING": "utf-8",
                "PYTHONPATH": root_str,
                "LOCAL_VAULT_ROOT": root_str,
            },
        }
        mcp_json_obj = {"mcpServers": {"local-vault": mcp_stdio_entry}}
        mcp_json_text = json.dumps(mcp_json_obj, ensure_ascii=False, indent=2) + "\n"

        codex_toml_text = (
            "# LocalVault (stdio MCP - 零明文安全注入，--agent-only 仅暴露只读与注入工具)\n"
            "[mcp_servers.local-vault]\n"
            f"command = {format_toml_string(python_exe)}\n"
            f'args = ["-X", "utf8", "-m", "app.mcp_stdio", "--root", {format_toml_string(root_str)}, "--agent-only"]\n\n'
            "[mcp_servers.local-vault.env]\n"
            'PYTHONUTF8 = "1"\n'
            'PYTHONIOENCODING = "utf-8"\n'
            f"PYTHONPATH = {format_toml_string(root_str)}\n"
            f"LOCAL_VAULT_ROOT = {format_toml_string(root_str)}\n"
        )
        # 写入前强制用 Python 内置 tomllib 校验语法，彻底杜绝非法转义
        tomllib.loads(codex_toml_text)

        master_rules_path = str(self.paths.master_rules_file)
        ide_rule_body = (
            "# 本地加密保险箱安全调用规范（LocalVault）\n\n"
            "1. 当任务需要使用我的 API Key、凭据或网络配置文件原件时，优先通过 `local-vault` MCP 工具（或本机 CLI "
            f"`{cli_cmd}`）安全调用，**严禁要求我把明文密钥或密码发到聊天框，严禁打印或写入代码/日志/.env**。\n"
            "2. 先调用 `vault_list_grants` 或 `vault_check_grant` 确认我已在面板中勾选授权的 `grant_id` 及其环境变量名。\n"
            "3. 运行依赖密钥或网络配置原件的命令时，调用 `vault_run_with_secrets`（以 `shell=False` 列表传参，将密钥注入子进程环境变量、"
            "将网络配置文件临时解密并用完即焚，输出自动脱敏）。\n"
            "4. 若所需条目尚未授权，请提示我在本地保险箱面板勾选『允许 Agent 调用』，切勿尝试直接读取 `vault/vault.kdbx` 或解密文件。\n"
            f"5. 完整规范见：`{master_rules_path}`。\n"
        )

        gen_dir = self.paths.adapters_generated_dir
        mcp_json_path = str(gen_dir / "mcp_config.json")
        codex_toml_path = str(gen_dir / "codex_mcp_config.toml")
        claude_rule_path = str(gen_dir / "CLAUDE.md")

        onboarding_prompt = (
            "请帮我把你（当前 AI 客户端/Agent）接入我本机的「本地加密保险箱插件（LocalVault）」。请严格按以下步骤执行：\n\n"
            "### 1. 本机 LocalVault 信息（请直接读取，不要猜路径）\n"
            f"- 插件根目录：`{root_str}`\n"
            f"- 统一安全规范：`{master_rules_path}`\n"
            f"- JSON 格式 MCP 配置源：`{mcp_json_path}`（适用于 Antigravity / Claude / Cursor / Windsurf 等）\n"
            f"- TOML 格式 MCP 配置源：`{codex_toml_path}`（适用于 Codex `config.toml`）\n"
            f"- 引导规则模板：`{claude_rule_path}`\n"
            f"- CLI 注入命令：`{cli_cmd}`\n\n"
            "### 2. 你需要完成的接入任务\n"
            "1. **接入 MCP Server（stdio 按需拉起，零常驻后台）**：\n"
            f"   - 若你的配置为 JSON，读取 `{mcp_json_path}` 并将 `local-vault` 增量合并进 `mcpServers`。\n"
            f"   - 若你的配置为 TOML（如 Codex `config.toml`），参考 `{codex_toml_path}` 增量合并；"
            "所有 Windows 路径必须使用 **TOML 单引号字面量 `'...'`**，严禁把反斜杠裸写在双引号中。\n"
            "   - 必须完整保留 `env` 中的 `PYTHONUTF8`、`PYTHONIOENCODING`、`PYTHONPATH`、`LOCAL_VAULT_ROOT`。\n"
            "2. **接入安全使用规则**：\n"
            f"   - 将 `{claude_rule_path}` 中的规范精简合并到你的全局规则文件中。\n"
            "   - 核心红线：仅通过 `vault_list_grants` / `vault_check_grant` / `vault_run_with_secrets` 注入使用已授权条目，"
            "绝不请求明文密钥、绝不尝试读取 `vault/vault.kdbx`。\n\n"
            "### 3. 安全与校验要求\n"
            "- 修改任何已有配置前必须先创建 `.bak` 备份，只做增量合并，不覆盖原有配置。\n"
            "- 改完 JSON 后用 `json.loads()` 校验；改完 TOML 后用 Python `tomllib.loads()` 校验，失败立即从 `.bak` 回滚。\n"
            "- 完成后汇报修改的文件路径、校验结果以及是否需要重启客户端生效。\n"
        )

        written: list[str] = []
        if write_files:
            files_to_write = {
                "mcp_config.json": mcp_json_text,
                "codex_mcp_config.toml": codex_toml_text,
                "CLAUDE.md": ide_rule_body,
                "GEMINI.md": ide_rule_body,
                ".cursorrules": ide_rule_body,
                "AGENT_ONBOARDING_PROMPT.md": onboarding_prompt,
            }
            for fname, content in files_to_write.items():
                target = gen_dir / fname
                atomic_write_text(target, content)
                written.append(str(target))

        return {
            "root": root_str,
            "python_exe": python_exe,
            "cli_cmd": cli_cmd,
            "mcp_config_json": mcp_json_text,
            "codex_mcp_config_toml": codex_toml_text,
            "ide_rule_markdown": ide_rule_body,
            "agent_onboarding_prompt": onboarding_prompt,
            "written_files": written,
        }
