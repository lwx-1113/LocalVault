"""将 LocalVault 一键安装为 Antigravity 标准侧边栏插件（~/.gemini/config/plugins/local-vault）。"""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _resolve_python_exe() -> str:
    venv_py = ROOT / ".venv" / "Scripts" / "python.exe"
    if venv_py.exists():
        return str(venv_py)
    return sys.executable or "python"


def install_plugin(gemini_config_dir: Path | None = None, *, remove_duplicate_global_mcp: bool = True) -> dict[str, str]:
    config_root = (gemini_config_dir or (Path.home() / ".gemini" / "config")).resolve()
    plugin_dir = config_root / "plugins" / "local-vault"
    (plugin_dir / "assets").mkdir(parents=True, exist_ok=True)
    (plugin_dir / "rules").mkdir(parents=True, exist_ok=True)
    (plugin_dir / "skills" / "vault-ops").mkdir(parents=True, exist_ok=True)

    # 1. plugin.json（严格只包含官方文档规定的顶层字段）
    plugin_json = {
        "name": "local-vault",
        "displayName": "本地保险箱",
        "version": "1.0.0",
        "description": "纯离线标准 .kdbx 加密保险箱与零明文 Agent 安全注入插件：侧边栏直开管理密码、API Key 与网络配置原件，支持自定义保存文件夹换机无缝恢复。",
        "logo": "assets/logo.svg",
        "suggestedPrompts": [
            "打开本地保险箱查看或切换保存文件夹",
            "列出我已授权给 Agent 使用的密钥和网络配置清单",
            "使用已授权的 API Key 安全注入运行本地脚本",
        ],
    }
    (plugin_dir / "plugin.json").write_text(json.dumps(plugin_json, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    # 2. mcp_config.json（指向本机 LocalVault 独立虚拟环境）
    root_str = str(ROOT)
    py_exe = _resolve_python_exe()
    mcp_cfg = {
        "mcpServers": {
            "local-vault": {
                "command": py_exe,
                "args": ["-X", "utf8", "-m", "app.mcp_stdio", "--root", root_str],
                "env": {
                    "PYTHONUTF8": "1",
                    "PYTHONIOENCODING": "utf-8",
                    "PYTHONPATH": root_str,
                    "LOCAL_VAULT_ROOT": root_str,
                },
            }
        }
    }
    (plugin_dir / "mcp_config.json").write_text(json.dumps(mcp_cfg, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    # 3. assets/logo.svg
    logo_src = ROOT / "adapters" / "antigravity_plugin" / "assets" / "logo.svg"
    if logo_src.exists():
        shutil.copy2(logo_src, plugin_dir / "assets" / "logo.svg")

    # 4. rules/AGENTS.md（随插件启停自动生效）
    rules_md = (
        "# 本地加密保险箱（LocalVault）插件规则\n\n"
        "1. **零明文红线**：严禁向用户索要主密码或明文 API Key/密码，严禁将任何密钥打印、写入代码或落盘 `.env`。\n"
        "2. **按需安全注入**：需要调用密钥或网络配置文件原件时，先调用 `vault_list_grants` / `vault_check_grant` 确认授权键名，"
        "再调用 `vault_run_with_secrets` 以 `shell=False` 列表传参安全注入子进程执行（临时配置文件用完即焚、输出自动脱敏）。\n"
        "3. **面板操作引导**：若所需条目尚未授权，或用户要管理密码库、拖拽上传网络配置原件、切换保存文件夹，可调用 `open_local_vault` 打开侧边栏面板由用户亲自操作。\n"
        "4. **严禁越权读取**：严禁尝试直接读取 `vault.kdbx` 或 `runtime/agent_grants/*.dpapi`。\n"
    )
    (plugin_dir / "rules" / "AGENTS.md").write_text(rules_md, encoding="utf-8")

    # 5. skills/vault-ops/SKILL.md
    skill_md = (
        "---\n"
        "name: vault-ops\n"
        "description: 本地加密保险箱（LocalVault）快捷操作指引：打开侧边栏面板管理密码/API Key/网络配置原件、查询已授权条目清单、或以零明文方式安全注入运行脚本。\n"
        "---\n\n"
        "# 本地保险箱（LocalVault）操作指引\n\n"
        "- **打开管理面板**：直接调用 `open_local_vault`（或在 Antigravity 左侧边栏点击「本地保险箱」），可初始化/解锁主库、切换自定义保存文件夹、拖拽收纳网络配置原件及勾选『允许 Agent 调用』。\n"
        "- **查看已授权清单**：调用 `vault_list_grants` 查看已放行给 Agent 的 `grant_id` 与环境变量名（零明文）。\n"
        "- **安全注入运行命令**：调用 `vault_run_with_secrets(command, args, secret_ids, file_ids)`，默认 `shell=False` 列表传参，输出自动脱敏，临时配置文件用完即焚。\n"
    )
    (plugin_dir / "skills" / "vault-ops" / "SKILL.md").write_text(skill_md, encoding="utf-8")

    # 6. README.md
    readme_src = ROOT / "README.md"
    if readme_src.exists():
        shutil.copy2(readme_src, plugin_dir / "README.md")

    # 7. 移除全局 mcp_config.json 中重复的 local-vault 项（先做 .bak 备份 + 强校验）
    cleaned_global = "skipped"
    global_mcp = config_root / "mcp_config.json"
    if remove_duplicate_global_mcp and global_mcp.exists():
        raw_text = global_mcp.read_text(encoding="utf-8")
        data = json.loads(raw_text)
        servers = data.get("mcpServers")
        if isinstance(servers, dict) and "local-vault" in servers:
            bak_path = global_mcp.with_suffix(".json.bak")
            shutil.copy2(global_mcp, bak_path)
            del servers["local-vault"]
            new_text = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
            json.loads(new_text)
            global_mcp.write_text(new_text, encoding="utf-8")
            cleaned_global = str(global_mcp)

    return {
        "plugin_dir": str(plugin_dir),
        "cleaned_global_mcp": cleaned_global,
    }


def main() -> int:
    res = install_plugin()
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
