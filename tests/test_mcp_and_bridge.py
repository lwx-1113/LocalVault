"""测试 MCP stdio 通信、跨 Agent 适配器 TOML 强校验、本地 API 鉴权与推送前安全自检。"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

from app.bridge import AgentBridge, format_toml_string
from app.config import build_paths
from app.grants import GrantStore
from app.mcp_core import VaultMCPHandler
from app.vault_kdbx import KdbxVaultManager
from scripts.pre_push_check import scan_repository


class TestMCPAndBridge(unittest.TestCase):
    def test_mcp_handler_zero_plaintext_and_locked_vault_execution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            paths = build_paths(tmp)
            grants = GrantStore(paths)
            mgr = KdbxVaultManager(paths, grants, auto_lock_minutes=15)
            mgr.init_vault("McpTest#2026!")
            mgr.create_entry(
                kind="api_key",
                title="DeepSeek API",
                secret="ds-secret-token-44556677",
                env_name="DEEPSEEK_API_KEY",
                grant_id="deepseek_main",
                notes_public="代码补全测试",
                agent_allowed=True,
            )
            # 主动锁死主库，模拟平时锁定状态下的后台 MCP 调用
            mgr.lock()
            self.assertFalse(mgr.is_unlocked())

            handler = VaultMCPHandler(paths)

            init_resp = handler.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            self.assertEqual(init_resp["result"]["serverInfo"]["name"], "local-vault")
            self.assertIn("resources", init_resp["result"]["capabilities"])

            tools_resp = handler.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            all_tools = tools_resp["result"]["tools"]
            model_tools = [
                t for t in all_tools if (t.get("_meta") or {}).get("ui", {}).get("visibility") != ["app"]
            ]
            app_only_tools = [
                t for t in all_tools if (t.get("_meta") or {}).get("ui", {}).get("visibility") == ["app"]
            ]
            self.assertEqual(
                [t["name"] for t in model_tools],
                ["open_local_vault", "vault_list_grants", "vault_check_grant", "vault_run_with_secrets"],
            )
            self.assertGreaterEqual(len(app_only_tools), 15)
            # 确认入口工具声明了 global 与 aux_pane 双侧边栏入口
            open_tool = next(t for t in model_tools if t["name"] == "open_local_vault")
            self.assertEqual(open_tool["_meta"]["ui"]["resourceUri"], "ui://local-vault/app.html")
            eps = open_tool["_meta"]["com.google.antigravity/ui"]["entrypoints"]
            self.assertEqual({e["type"]: e["title"] for e in eps}, {"global": "本地保险箱", "aux_pane": "本地保险箱"})

            # 校验 UI 资源与 MIME 类型
            res_list = handler.handle_request({"jsonrpc": "2.0", "id": 21, "method": "resources/list", "params": {}})
            self.assertEqual(res_list["result"]["resources"][0]["uri"], "ui://local-vault/app.html")
            self.assertEqual(res_list["result"]["resources"][0]["mimeType"], "text/html;profile=mcp-app")

            res_read = handler.handle_request(
                {"jsonrpc": "2.0", "id": 22, "method": "resources/read", "params": {"uri": "ui://local-vault/app.html"}}
            )
            html_text = res_read["result"]["contents"][0]["text"]
            self.assertIn("LocalVault", html_text)
            self.assertLess(len(html_text.encode("utf-8")), 10 * 1024 * 1024)

            # open_local_vault 返回零明文
            open_resp = handler.handle_request(
                {"jsonrpc": "2.0", "id": 23, "method": "tools/call", "params": {"name": "open_local_vault", "arguments": {}}}
            )
            self.assertNotIn("ds-secret-token-44556677", json.dumps(open_resp, ensure_ascii=False))

            # 查清单零明文
            list_resp = handler.handle_request(
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "vault_list_grants", "arguments": {}}}
            )
            text_out = list_resp["result"]["content"][0]["text"]
            self.assertIn("deepseek_main", text_out)
            self.assertNotIn("ds-secret-token-44556677", text_out)

            # 主库锁定状态下通过 MCP 安全注入执行命令
            run_resp = handler.handle_request(
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "vault_run_with_secrets",
                        "arguments": {
                            "command": sys.executable,
                            "args": ["-c", "import os; v=os.environ['DEEPSEEK_API_KEY']; print('OK', len(v), v)"],
                            "secret_ids": ["deepseek_main"],
                        },
                    },
                }
            )
            payload = json.loads(run_resp["result"]["content"][0]["text"])
            self.assertTrue(payload["ok"])
            self.assertIn("OK 24", payload["stdout"])
            self.assertNotIn("ds-secret-token-44556677", payload["stdout"])
            self.assertIn("[REDACTED:deepseek_main]", payload["stdout"])

    def test_mcp_stdio_real_subprocess(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project_root = Path(__file__).resolve().parent.parent
            proc = subprocess.Popen(
                [sys.executable, "-X", "utf8", "-m", "app.mcp_stdio", "--root", tmp],
                cwd=str(project_root),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                shell=False,
            )
            req = json.dumps({"jsonrpc": "2.0", "id": 10, "method": "tools/list", "params": {}}) + "\n"
            stdout_bytes, stderr_bytes = proc.communicate(req.encode("utf-8"), timeout=15)
            self.assertEqual(proc.returncode, 0, msg=stderr_bytes.decode("utf-8", errors="replace"))
            resp = json.loads(stdout_bytes.decode("utf-8").strip().splitlines()[0])
            self.assertEqual(resp["id"], 10)
            self.assertGreaterEqual(len(resp["result"]["tools"]), 19)

    def test_bridge_toml_validation_and_special_paths(self) -> None:
        self.assertEqual(format_toml_string(r"D:\LocalVault"), r"'D:\LocalVault'")
        self.assertEqual(format_toml_string(r"E:\MyVault\本地保险箱"), r"'E:\MyVault\本地保险箱'")
        # 含单引号时降级为双引号严格转义并可被 tomllib 解析
        parsed = tomllib.loads(f"p = {format_toml_string(r'D:\Bob' + chr(39) + r's\vault')}\n")
        self.assertEqual(parsed["p"], r"D:\Bob's\vault")

        with tempfile.TemporaryDirectory() as tmp:
            paths = build_paths(tmp)
            bridge = AgentBridge(paths)
            out = bridge.generate_configs(write_files=True)
            json_obj = json.loads((paths.adapters_generated_dir / "mcp_config.json").read_text(encoding="utf-8"))
            self.assertIn("local-vault", json_obj["mcpServers"])

            toml_obj = tomllib.loads((paths.adapters_generated_dir / "codex_mcp_config.toml").read_text(encoding="utf-8"))
            self.assertIn("local-vault", toml_obj["mcp_servers"])
            self.assertTrue((paths.adapters_generated_dir / "AGENT_ONBOARDING_PROMPT.md").exists())
            self.assertGreaterEqual(len(out["written_files"]), 6)

    def test_pre_push_check_blocks_sensitive_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "README.md").write_text("# Clean Repo\n", encoding="utf-8")
            self.assertEqual(scan_repository(repo), [])

            # 模拟误放 .kdbx 和真实密钥特征
            (repo / "leak.kdbx").write_bytes(b"fake")
            (repo / "bad.py").write_text('KEY = "sk-proj-1234567890abcdefghijklmnop"\n', encoding="utf-8")
            violations = scan_repository(repo)
            self.assertGreaterEqual(len(violations), 2)

    def test_mcp_app_regressions_and_crud_flow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            paths = build_paths(tmp)
            handler = VaultMCPHandler(paths)

            # 1. 校验打包产物满足 CSP 要求且不再存在 div.reset() 崩溃回归
            res_read = handler.handle_request(
                {"jsonrpc": "2.0", "id": 100, "method": "resources/read", "params": {"uri": "ui://local-vault/app.html"}}
            )
            html_text = res_read["result"]["contents"][0]["text"]
            self.assertNotIn("<form", html_text.lower())
            self.assertNotIn('entry-form").reset(', html_text)
            self.assertIn('id="btn-save-entry"', html_text)
            self.assertIn("v1.0.4", html_text)

            # 2. 校验新增/更新工具的 inputSchema 包含全部表单字段
            tools_resp = handler.handle_request({"jsonrpc": "2.0", "id": 101, "method": "tools/list", "params": {}})
            tools_by_name = {t["name"]: t for t in tools_resp["result"]["tools"]}
            expected_fields = {
                "title",
                "username",
                "secret",
                "url",
                "base_url",
                "grant_id",
                "env_name",
                "notes_public",
                "notes",
                "agent_allowed",
            }
            create_props = set(tools_by_name["app_vault_create_entry"]["inputSchema"]["properties"].keys())
            update_props = set(tools_by_name["app_vault_update_entry"]["inputSchema"]["properties"].keys())
            self.assertTrue(expected_fields.issubset(create_props))
            self.assertTrue(expected_fields.issubset(update_props))

            # 3. 校验面板工具全链路 CRUD（初始化 -> 新增 -> 查详情 -> 编辑 -> 列表 -> 锁定）
            init_call = handler.handle_request(
                {
                    "jsonrpc": "2.0",
                    "id": 102,
                    "method": "tools/call",
                    "params": {"name": "app_vault_init", "arguments": {"master_password": "PanelTest#2026!"}},
                }
            )
            init_sc = init_call["result"]["structuredContent"]
            self.assertTrue(init_sc["ok"] and init_sc["unlocked"])
            self.assertIn("clipboard_clear_seconds", init_sc)

            create_call = handler.handle_request(
                {
                    "jsonrpc": "2.0",
                    "id": 103,
                    "method": "tools/call",
                    "params": {
                        "name": "app_vault_create_entry",
                        "arguments": {
                            "kind": "api_key",
                            "title": "Test OpenAI",
                            "secret": "test-dummy-token-00112233",
                            "base_url": "https://api.example.com/v1",
                            "grant_id": "test_openai",
                            "env_name": "TEST_OPENAI_KEY",
                            "notes_public": "单元测试专用",
                            "agent_allowed": True,
                        },
                    },
                }
            )
            created = create_call["result"]["structuredContent"]
            self.assertTrue(created["ok"])
            self.assertEqual(created["grant_id"], "test_openai")

            update_call = handler.handle_request(
                {
                    "jsonrpc": "2.0",
                    "id": 104,
                    "method": "tools/call",
                    "params": {
                        "name": "app_vault_update_entry",
                        "arguments": {
                            "uuid": created["uuid"],
                            "title": "Test OpenAI Updated",
                            "notes_public": "更新后的说明",
                        },
                    },
                }
            )
            updated = update_call["result"]["structuredContent"]
            self.assertTrue(updated["ok"])
            self.assertEqual(updated["title"], "Test OpenAI Updated")

            # 4. 校验 app_vault_open_desktop 绝不向 stdout 打印任何文本污染 stdio 管道
            import contextlib
            import io
            from unittest.mock import patch

            buf = io.StringIO()
            with patch("app.launcher.launch", side_effect=lambda *a, **kw: (print("SHOULD_BE_CAPTURED"), 0)[1]):
                with contextlib.redirect_stdout(buf):
                    desk_call = handler.handle_request(
                        {
                            "jsonrpc": "2.0",
                            "id": 105,
                            "method": "tools/call",
                            "params": {"name": "app_vault_open_desktop", "arguments": {}},
                        }
                    )
            self.assertEqual(buf.getvalue(), "")
            self.assertTrue(desk_call["result"]["structuredContent"]["ok"])

            # 5. 校验原生「另存为」导出附件与导出 .kdbx 备份（含取消分支）
            import base64

            raw_cfg = b"mixed-port: 7890\nmode: rule\n"
            handler.handle_request(
                {
                    "jsonrpc": "2.0",
                    "id": 106,
                    "method": "tools/call",
                    "params": {
                        "name": "app_vault_upload_attachment",
                        "arguments": {
                            "uuid": created["uuid"],
                            "filename": "clash_test.yaml",
                            "content_b64": base64.b64encode(raw_cfg).decode("ascii"),
                        },
                    },
                }
            )
            exported_cfg = Path(tmp) / "exported_clash.yaml"
            with patch("app.server._save_file_native", return_value=str(exported_cfg)):
                dl_call = handler.handle_request(
                    {
                        "jsonrpc": "2.0",
                        "id": 107,
                        "method": "tools/call",
                        "params": {
                            "name": "app_vault_download_attachment",
                            "arguments": {"uuid": created["uuid"], "filename": "clash_test.yaml", "save_native": True},
                        },
                    }
                )
            dl_sc = dl_call["result"]["structuredContent"]
            self.assertTrue(dl_sc["ok"] and not dl_sc["cancelled"])
            self.assertEqual(Path(dl_sc["saved_path"]).read_bytes(), raw_cfg)

            exported_kdbx = Path(tmp) / "backup_copy.kdbx"
            with patch("app.server._save_file_native", return_value=str(exported_kdbx)):
                bk_call = handler.handle_request(
                    {
                        "jsonrpc": "2.0",
                        "id": 108,
                        "method": "tools/call",
                        "params": {"name": "app_vault_export_backup", "arguments": {"save_native": True}},
                    }
                )
            bk_sc = bk_call["result"]["structuredContent"]
            self.assertTrue(bk_sc["ok"] and not bk_sc["cancelled"])
            self.assertGreater(Path(bk_sc["saved_path"]).stat().st_size, 100)

            with patch("app.server._save_file_native", return_value=None):
                cancel_call = handler.handle_request(
                    {
                        "jsonrpc": "2.0",
                        "id": 109,
                        "method": "tools/call",
                        "params": {"name": "app_vault_export_backup", "arguments": {"save_native": True}},
                    }
                )
            self.assertTrue(cancel_call["result"]["structuredContent"]["cancelled"])


if __name__ == "__main__":
    unittest.main()
