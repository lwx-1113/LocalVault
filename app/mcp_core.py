"""LocalVault MCP 核心协议处理器：零明文 Agent 工具 + 原生 Antigravity MCP App 侧边栏界面。"""

from __future__ import annotations

import base64
import contextlib
import io
import json
import os
from pathlib import Path
from typing import Any

from . import __version__
from .bridge import AgentBridge
from .config import MAX_ATTACHMENT_BYTES, VaultPaths, atomic_write_bytes, build_paths, load_config
from .dpapi import cleanup_stale_ephemeral_dirs
from .grants import GrantConflictError, GrantNotFoundError, GrantStore
from .runner import RunnerError, run_with_secrets
from .vault_kdbx import KdbxVaultManager, VaultError

PROTOCOL_VERSION = "2024-11-05"
APP_RESOURCE_URI = "ui://local-vault/app.html"
APP_MIME_TYPE = "text/html;profile=mcp-app"
AGENT_ONLY_TOOL_NAMES = frozenset({"vault_list_grants", "vault_check_grant", "vault_run_with_secrets"})

APP_ONLY_META = {"ui": {"visibility": ["app"]}}
PANE_ENTRYPOINT_META = {
    "ui": {"resourceUri": APP_RESOURCE_URI},
    "com.google.antigravity/ui": {
        "entrypoints": [
            {"type": "global", "title": "本地保险箱"},
            {"type": "aux_pane", "title": "本地保险箱"},
        ]
    },
}


def _model_visible_tools() -> list[dict[str, Any]]:
    """AI 模型可见工具：严守零明文红线，永远不返回任何密钥、密码或配置文件原文。"""
    return [
        {
            "name": "open_local_vault",
            "title": "本地保险箱",
            "description": (
                "打开本地保险箱图形管理面板（仅返回主库初始化/锁定状态与已授权数量等公开信息，绝不返回明文）。"
                "用户在面板中可自行解锁主库、管理密码/API Key/网络配置原件、切换保存文件夹或勾选『允许 Agent 调用』。"
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "view": {
                        "type": "string",
                        "enum": ["all", "password", "api_key", "network_config", "agent"],
                        "description": "可选，打开后默认展示的分类视图。",
                    }
                },
                "additionalProperties": False,
            },
            "_meta": PANE_ENTRYPOINT_META,
        },
        {
            "name": "vault_list_grants",
            "description": (
                "列出 LocalVault 中已勾选允许 Agent 调用的授权条目元数据（仅返回 grant_id、分类、建议环境变量名、"
                "文件名和公开用途备注，绝不返回任何明文密码、API Key 或文件内容）。"
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "kind": {
                        "type": "string",
                        "enum": ["api_key", "network_config", "password"],
                        "description": "可选，按分类筛选授权条目。",
                    }
                },
                "additionalProperties": False,
            },
        },
        {
            "name": "vault_check_grant",
            "description": (
                "检查某个 grant_id 是否已在 LocalVault 中授权且加密载荷完好，返回其环境变量名或文件名映射（零明文）。"
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "grant_id": {
                        "type": "string",
                        "description": "要检查的授权条目 grant_id。",
                    }
                },
                "required": ["grant_id"],
                "additionalProperties": False,
            },
        },
        {
            "name": "vault_run_with_secrets",
            "description": (
                "以安全注入方式（shell=False 列表传参）运行本机命令：将 secret_ids 对应密钥仅注入子进程环境变量，"
                "将 file_ids 对应网络配置文件原件解密至临时路径注入环境变量并在执行后立即覆写销毁，"
                "同时对 stdout/stderr 自动脱敏防止任何敏感值泄露到对话上下文。"
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "command": {
                        "type": "string",
                        "description": "要执行的可执行程序路径或命令名（例如 python、node、curl），严禁拼整行 shell 字符串。",
                    },
                    "args": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "命令参数列表（按 shell=False 传入）；支持用 {{vault_file:<grant_id>}} 占位符引用临时配置文件路径。",
                    },
                    "secret_ids": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "要注入子进程环境变量的 grant_id 列表，支持 'grant_id:CUSTOM_ENV' 覆盖变量名。",
                    },
                    "file_ids": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "要临时解密注入的网络配置原件 grant_id 列表，用完即焚。",
                    },
                    "cwd": {
                        "type": "string",
                        "description": "可选，子进程工作目录绝对路径。",
                    },
                    "timeout_sec": {
                        "type": "integer",
                        "description": "可选，超时时间（秒），默认 120，最大 600。",
                    },
                },
                "required": ["command"],
                "additionalProperties": False,
            },
        },
    ]


def _app_only_tools() -> list[dict[str, Any]]:
    """仅 MCP App 面板内部可调用的工具（visibility: ['app']，AI 模型完全不可见、无法调用）。"""
    def _spec(name: str, desc: str, props: dict[str, Any] | None = None, required: list[str] | None = None) -> dict[str, Any]:
        return {
            "name": name,
            "description": desc,
            "inputSchema": {
                "type": "object",
                "properties": props or {},
                **({"required": required} if required else {}),
            },
            "_meta": APP_ONLY_META,
        }

    return [
        _spec("app_vault_status", "获取主库状态（仅面板可见）"),
        _spec("app_vault_init", "初始化标准 .kdbx 主库（仅面板可见）", {"master_password": {"type": "string"}}, ["master_password"]),
        _spec("app_vault_unlock", "解锁主库并自动重建本机 DPAPI 授权（仅面板可见）", {"master_password": {"type": "string"}}, ["master_password"]),
        _spec("app_vault_lock", "立即锁定主库（仅面板可见）"),
        _spec("app_vault_pick_folder", "弹出 Windows 原生文件夹选择框（仅面板可见）"),
        _spec("app_vault_inspect_dir", "预检目标保存文件夹（仅面板可见）", {"path": {"type": "string"}}, ["path"]),
        _spec(
            "app_vault_switch_dir",
            "切换保存文件夹（仅面板可见）",
            {"path": {"type": "string"}, "copy_current_vault": {"type": "boolean"}},
            ["path"],
        ),
        _spec("app_vault_list_entries", "列出主库资产条目（仅面板可见）", {"kind": {"type": "string"}, "q": {"type": "string"}}),
        _spec("app_vault_get_entry", "获取单条资产详情（仅面板可见）", {"uuid": {"type": "string"}}, ["uuid"]),
        _spec(
            "app_vault_create_entry",
            "新增资产条目（仅面板可见）",
            {
                "kind": {"type": "string", "enum": ["password", "api_key", "network_config"]},
                "title": {"type": "string"},
                "username": {"type": "string"},
                "secret": {"type": "string"},
                "url": {"type": "string"},
                "base_url": {"type": "string"},
                "grant_id": {"type": "string"},
                "env_name": {"type": "string"},
                "notes_public": {"type": "string"},
                "notes": {"type": "string"},
                "agent_allowed": {"type": "boolean"},
            },
            ["kind", "title"],
        ),
        _spec(
            "app_vault_update_entry",
            "更新资产条目（仅面板可见）",
            {
                "uuid": {"type": "string"},
                "title": {"type": "string"},
                "username": {"type": "string"},
                "secret": {"type": "string"},
                "url": {"type": "string"},
                "base_url": {"type": "string"},
                "grant_id": {"type": "string"},
                "env_name": {"type": "string"},
                "notes_public": {"type": "string"},
                "notes": {"type": "string"},
                "agent_allowed": {"type": "boolean"},
            },
            ["uuid"],
        ),
        _spec("app_vault_delete_entry", "删除资产条目（仅面板可见）", {"uuid": {"type": "string"}}, ["uuid"]),
        _spec("app_vault_toggle_grant", "开关单条目的 Agent 授权（仅面板可见）", {"uuid": {"type": "string"}, "allowed": {"type": "boolean"}}, ["uuid", "allowed"]),
        _spec(
            "app_vault_upload_attachment",
            "上传加密附件或网络配置原件（仅面板可见）",
            {"uuid": {"type": "string"}, "filename": {"type": "string"}, "content_b64": {"type": "string"}},
            ["uuid", "filename", "content_b64"],
        ),
        _spec(
            "app_vault_read_attachment_text",
            "读取文本类网络配置内容供在线预览微调（仅面板可见）",
            {"uuid": {"type": "string"}, "filename": {"type": "string"}},
            ["uuid", "filename"],
        ),
        _spec(
            "app_vault_save_attachment_text",
            "保存在线微调后的文本配置并自动留存历史（仅面板可见）",
            {"uuid": {"type": "string"}, "filename": {"type": "string"}, "content": {"type": "string"}},
            ["uuid", "filename", "content"],
        ),
        _spec(
            "app_vault_delete_attachment",
            "删除附件（仅面板可见）",
            {"uuid": {"type": "string"}, "filename": {"type": "string"}},
            ["uuid", "filename"],
        ),
        _spec(
            "app_vault_download_attachment",
            "导出附件字节或通过系统另存为对话框直接保存至本地（仅面板可见）",
            {
                "uuid": {"type": "string"},
                "filename": {"type": "string"},
                "save_native": {"type": "boolean"},
            },
            ["uuid", "filename"],
        ),
        _spec(
            "app_vault_export_backup",
            "导出加密 .kdbx 备份副本或通过系统另存为对话框直接保存至本地（仅面板可见）",
            {"save_native": {"type": "boolean"}},
        ),
        _spec("app_vault_get_history", "获取条目 .kdbx 历史版本（仅面板可见）", {"uuid": {"type": "string"}}, ["uuid"]),
        _spec("app_vault_get_adapters", "获取跨 Agent 通用接入配置（仅面板可见）"),
        _spec("app_vault_open_desktop", "拉起外部独立桌面窗口（仅面板可见）"),
    ]


def _tool_definitions(*, agent_only: bool = False) -> list[dict[str, Any]]:
    if agent_only:
        return [t for t in _model_visible_tools() if t["name"] in AGENT_ONLY_TOOL_NAMES]
    return _model_visible_tools() + _app_only_tools()


class VaultMCPHandler:
    """
    处理 JSON-RPC 2.0 MCP 请求：
    - Agent 工具（vault_list_grants / vault_check_grant / vault_run_with_secrets）仅依赖 Layer 2 DPAPI，
      不受主库锁定影响；
    - MCP App 侧边栏界面通过 ui://local-vault/app.html 与 visibility=['app'] 工具独立交互；
    - 当 agent_only=True（外部客户端模式）时，服务端彻底关闭所有管理面板工具与 UI 资源。
    """

    def __init__(
        self,
        paths: VaultPaths,
        grant_store: GrantStore | None = None,
        *,
        agent_only: bool | None = None,
    ) -> None:
        self.paths = paths
        cleanup_stale_ephemeral_dirs(paths.ephemeral_dir)
        self.grant_store = grant_store or GrantStore(paths)
        if agent_only is None:
            env_flag = os.environ.get("LOCAL_VAULT_AGENT_ONLY", "").strip().lower()
            self.agent_only = env_flag in ("1", "true", "yes", "on")
        else:
            self.agent_only = bool(agent_only)
        cfg = load_config(paths)
        auto_lock_min = int(cfg.get("security", {}).get("auto_lock_minutes", 15))
        self.clipboard_clear_sec = int(cfg.get("security", {}).get("clipboard_clear_seconds", 15))
        self.vault = KdbxVaultManager(paths, self.grant_store, auto_lock_minutes=auto_lock_min)
        self.bridge = AgentBridge(paths)

    def _app_html_path(self) -> Path:
        return self.paths.web_dir / "mcp_app.html"

    def _read_app_html(self) -> str:
        html_path = self._app_html_path()
        if html_path.exists():
            return html_path.read_text(encoding="utf-8")
        return (
            "<!doctype html><html lang='zh-CN'><meta charset='utf-8'>"
            "<body style='background:#0b0f17;color:#f1f5f9;font-family:sans-serif;padding:24px'>"
            "<h3>LocalVault 侧边栏前端尚未构建</h3>"
            "<p>请在 D:\\LocalVault\\mcp_app_src 运行 npm run build 生成 app/web/mcp_app.html。</p>"
            "</body></html>"
        )

    def handle_request(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        method = msg.get("method")
        req_id = msg.get("id")
        params = msg.get("params") or {}

        if req_id is None and isinstance(method, str) and method.startswith("notifications/"):
            return None

        try:
            if method == "initialize":
                return self._ok(
                    req_id,
                    {
                        "protocolVersion": PROTOCOL_VERSION,
                        "capabilities": {
                            "tools": {},
                            "resources": {},
                        },
                        "serverInfo": {
                            "name": "local-vault",
                            "version": __version__,
                        },
                    },
                )
            if method == "ping":
                return self._ok(req_id, {})
            if method == "tools/list":
                return self._ok(req_id, {"tools": _tool_definitions(agent_only=self.agent_only)})
            if method == "resources/list":
                if self.agent_only:
                    return self._ok(req_id, {"resources": []})
                return self._ok(
                    req_id,
                    {
                        "resources": [
                            {
                                "uri": APP_RESOURCE_URI,
                                "name": "本地保险箱",
                                "description": "LocalVault 本地加密保险箱侧边栏交互界面",
                                "mimeType": APP_MIME_TYPE,
                                "_meta": {"ui": {"prefersBorder": False}},
                            }
                        ]
                    },
                )
            if method == "resources/read":
                if self.agent_only:
                    return self._error(req_id, -32602, "当前服务处于 agent-only 隔离模式，不提供管理面板资源。")
                uri = str(params.get("uri") or "")
                if uri != APP_RESOURCE_URI:
                    return self._error(req_id, -32602, f"Unknown resource URI: {uri}")
                return self._ok(
                    req_id,
                    {
                        "contents": [
                            {
                                "uri": APP_RESOURCE_URI,
                                "mimeType": APP_MIME_TYPE,
                                "text": self._read_app_html(),
                                "_meta": {"ui": {"prefersBorder": False}},
                            }
                        ]
                    },
                )
            if method == "tools/call":
                tool_name = str(params.get("name") or "")
                arguments = params.get("arguments") or {}
                if not isinstance(arguments, dict):
                    raise ValueError("tools/call 的 arguments 必须是 JSON 对象。")
                result = self._call_tool(tool_name, arguments)
                return self._ok(
                    req_id,
                    {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(result, ensure_ascii=False, indent=2),
                            }
                        ],
                        "structuredContent": result,
                        "isError": False,
                    },
                )
            return self._error(req_id, -32601, f"Method not found: {method}")
        except (GrantNotFoundError, GrantConflictError, RunnerError, VaultError, ValueError) as exc:
            err_payload = {"ok": False, "error": str(exc)}
            return self._ok(
                req_id,
                {
                    "content": [{"type": "text", "text": json.dumps(err_payload, ensure_ascii=False)}],
                    "structuredContent": err_payload,
                    "isError": True,
                },
            )
        except Exception as exc:
            return self._error(req_id, -32000, f"Internal error: {exc}")

    def _sync_paths_if_locked(self) -> None:
        """锁定状态下重新读取 config.local.json，避免与独立桌面窗口切换保存文件夹后路径不同步。"""
        if not self.vault.is_unlocked():
            fresh = build_paths(self.paths.root)
            if fresh.vault_file != self.paths.vault_file:
                self.paths = fresh
                self.vault.paths = fresh

    def _enrich_status(self, st: dict[str, Any]) -> dict[str, Any]:
        st["clipboard_clear_seconds"] = self.clipboard_clear_sec
        st["version"] = __version__
        st["ok"] = True
        return st

    def _status_payload(self) -> dict[str, Any]:
        self._sync_paths_if_locked()
        return self._enrich_status(self.vault.status())

    def _call_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if self.agent_only and name not in AGENT_ONLY_TOOL_NAMES:
            raise ValueError(f"当前处于 agent-only 安全隔离模式，禁止调用管理工具: {name}")

        # === 1. AI 模型可见的零明文工具 ===
        if name == "open_local_vault":
            st = self._status_payload()
            st["initial_view"] = str(args.get("view") or "all")
            st["security_note"] = "已打开本地保险箱界面，密码与密钥明文仅对面板内用户可见。"
            return st

        if name == "vault_list_grants":
            kind = args.get("kind")
            grants = self.grant_store.list_grants(kind=kind)
            return {
                "ok": True,
                "count": len(grants),
                "grants": grants,
                "security_note": "仅返回已授权条目的公开元数据，严禁向对话输出明文密钥。",
            }

        if name == "vault_check_grant":
            grant_id = str(args.get("grant_id") or "").strip()
            if not grant_id:
                raise ValueError("grant_id 不能为空。")
            meta = self.grant_store.get_grant_meta(grant_id)
            return {"ok": True, "grant": meta}

        if name == "vault_run_with_secrets":
            command = str(args.get("command") or "").strip()
            cmd_args = args.get("args") or []
            secret_ids = args.get("secret_ids") or []
            file_ids = args.get("file_ids") or []
            cwd = args.get("cwd")
            timeout_sec = int(args.get("timeout_sec") or 120)
            return run_with_secrets(
                self.paths,
                self.grant_store,
                command=command,
                args=list(cmd_args),
                secret_ids=list(secret_ids),
                file_ids=list(file_ids),
                cwd=cwd,
                timeout_sec=timeout_sec,
            )

        # === 2. 仅 UI App 可见（visibility: ['app']）的管理工具 ===
        if name == "app_vault_status":
            return self._status_payload()

        if name == "app_vault_init":
            st = self.vault.init_vault(str(args.get("master_password") or ""))
            return self._enrich_status(st)

        if name == "app_vault_unlock":
            st = self.vault.unlock(str(args.get("master_password") or ""))
            return self._enrich_status(st)

        if name == "app_vault_lock":
            st = self.vault.lock()
            return self._enrich_status(st)

        if name == "app_vault_pick_folder":
            from .server import _pick_folder_native

            init_dir = str(self.vault.paths.vault_dir) if self.vault.paths.vault_dir.exists() else ""
            selected = _pick_folder_native(init_dir, timeout_sec=90)
            if not selected:
                return {"ok": True, "cancelled": True, "path": "", "info": None}
            info = self.vault.inspect_vault_dir(selected)
            return {"ok": True, "cancelled": False, "path": info["vault_dir"], "info": info}

        if name == "app_vault_inspect_dir":
            info = self.vault.inspect_vault_dir(str(args.get("path") or ""))
            info["ok"] = True
            return info

        if name == "app_vault_switch_dir":
            st = self.vault.switch_vault_dir(
                str(args.get("path") or ""),
                copy_current_vault=bool(args.get("copy_current_vault", False)),
            )
            self.paths = self.vault.paths
            return self._enrich_status(st)

        if name == "app_vault_list_entries":
            entries = self.vault.list_entries(kind=args.get("kind"), query=args.get("q"))
            grants = self.grant_store.list_grants()
            return {"ok": True, "count": len(entries), "entries": entries, "grants": grants}

        if name == "app_vault_get_entry":
            entry = self.vault.get_entry(str(args.get("uuid") or ""), include_secret=True)
            entry["ok"] = True
            return entry

        if name == "app_vault_create_entry":
            entry = self.vault.create_entry(
                kind=str(args.get("kind") or "api_key"),
                title=str(args.get("title") or ""),
                username=str(args.get("username") or ""),
                secret=str(args.get("secret") or ""),
                url=str(args.get("url") or ""),
                base_url=str(args.get("base_url") or ""),
                env_name=str(args.get("env_name") or ""),
                grant_id=str(args.get("grant_id") or ""),
                notes=str(args.get("notes") or ""),
                notes_public=str(args.get("notes_public") or ""),
                agent_allowed=bool(args.get("agent_allowed", False)),
                allowed_commands=str(args.get("allowed_commands") or ""),
            )
            entry["ok"] = True
            return entry

        if name == "app_vault_update_entry":
            uuid = str(args.get("uuid") or "")
            allowed_fields = (
                "title",
                "username",
                "secret",
                "url",
                "base_url",
                "env_name",
                "grant_id",
                "notes",
                "notes_public",
                "agent_allowed",
                "allowed_commands",
            )
            kwargs = {k: args[k] for k in allowed_fields if k in args}
            entry = self.vault.update_entry(uuid, **kwargs)
            entry["ok"] = True
            return entry

        if name == "app_vault_delete_entry":
            self.vault.delete_entry(str(args.get("uuid") or ""))
            return {"ok": True}

        if name == "app_vault_toggle_grant":
            entry = self.vault.toggle_agent_grant(str(args.get("uuid") or ""), bool(args.get("allowed", False)))
            entry["ok"] = True
            return entry

        if name == "app_vault_upload_attachment":
            data = base64.b64decode(str(args.get("content_b64") or ""))
            if len(data) > MAX_ATTACHMENT_BYTES:
                raise VaultError(f"单个附件大小不能超过 {MAX_ATTACHMENT_BYTES // (1024 * 1024)} MB。")
            entry = self.vault.upload_attachment(str(args.get("uuid") or ""), str(args.get("filename") or "config.conf"), data)
            entry["ok"] = True
            return entry

        if name == "app_vault_read_attachment_text":
            fname, data = self.vault.read_attachment(str(args.get("uuid") or ""), str(args.get("filename") or ""))
            text = data.decode("utf-8", errors="replace")
            return {"ok": True, "filename": fname, "content": text, "size_bytes": len(data)}

        if name == "app_vault_save_attachment_text":
            entry = self.vault.update_text_attachment(
                str(args.get("uuid") or ""),
                str(args.get("filename") or ""),
                str(args.get("content") or ""),
            )
            entry["ok"] = True
            return entry

        if name == "app_vault_delete_attachment":
            entry = self.vault.delete_attachment(str(args.get("uuid") or ""), str(args.get("filename") or ""))
            entry["ok"] = True
            return entry

        if name == "app_vault_download_attachment":
            fname, data = self.vault.read_attachment(str(args.get("uuid") or ""), str(args.get("filename") or ""))
            if bool(args.get("save_native", False)):
                from .server import _save_file_native

                target = _save_file_native(fname, timeout_sec=90)
                if not target:
                    return {"ok": True, "cancelled": True, "filename": fname, "saved_path": ""}
                target_path = Path(target).expanduser().resolve()
                atomic_write_bytes(target_path, data)
                return {
                    "ok": True,
                    "cancelled": False,
                    "filename": target_path.name,
                    "saved_path": str(target_path),
                    "size_bytes": len(data),
                }
            return {
                "ok": True,
                "filename": fname,
                "content_b64": base64.b64encode(data).decode("ascii"),
                "size_bytes": len(data),
            }

        if name == "app_vault_export_backup":
            fname, raw = self.vault.export_backup_bytes()
            if bool(args.get("save_native", False)):
                from .server import _save_file_native

                target = _save_file_native(fname, timeout_sec=90)
                if not target:
                    return {"ok": True, "cancelled": True, "filename": fname, "saved_path": ""}
                target_path = Path(target).expanduser().resolve()
                atomic_write_bytes(target_path, raw)
                return {
                    "ok": True,
                    "cancelled": False,
                    "filename": target_path.name,
                    "saved_path": str(target_path),
                    "size_bytes": len(raw),
                }
            return {
                "ok": True,
                "filename": fname,
                "content_b64": base64.b64encode(raw).decode("ascii"),
                "size_bytes": len(raw),
            }

        if name == "app_vault_get_history":
            return {"ok": True, "history": self.vault.get_entry_history(str(args.get("uuid") or ""))}

        if name == "app_vault_get_adapters":
            out = self.bridge.generate_configs(write_files=True)
            out["ok"] = True
            return out

        if name == "app_vault_open_desktop":
            from .launcher import launch

            # 双重保险：静默模式 + 重定向 stdout，杜绝任何文本输出污染 MCP stdio 协议流
            with contextlib.redirect_stdout(io.StringIO()):
                rc = launch(self.paths.root, no_browser=False, quiet=True)
            return {"ok": rc == 0}

        raise ValueError(f"未知工具: {name}")

    @staticmethod
    def _ok(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    @staticmethod
    def _error(req_id: Any, code: int, message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}
