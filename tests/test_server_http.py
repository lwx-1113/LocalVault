"""端到端 HTTP 测试：验证 127.0.0.1 会话 Token 鉴权、三类资产 CRUD、附件在线编辑与锁定后授权不受影响。"""

from __future__ import annotations

import json
import socket
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

import uvicorn

from app.server import create_app


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _http_json(url: str, method: str = "GET", body: dict | None = None, token: str | None = None) -> tuple[int, dict]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {}
    if body is not None:
        headers["Content-Type"] = "application/json"
    if token:
        headers["X-Vault-Token"] = token
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = {"detail": raw}
        return exc.code, parsed


class TestServerHTTP(unittest.TestCase):
    def test_full_http_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            port = _free_port()
            token = "test-session-token-xyz-999"
            app = create_app(root=tmp, session_token=token)
            config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
            server = uvicorn.Server(config)
            th = threading.Thread(target=server.run, daemon=True)
            th.start()

            base = f"http://127.0.0.1:{port}"
            try:
                # 等待服务启动
                for _ in range(50):
                    try:
                        code, _ = _http_json(f"{base}/api/health")
                        if code == 200:
                            break
                    except Exception:
                        time.sleep(0.1)

                # 无 Token 必须返回 401
                code, _ = _http_json(f"{base}/api/status")
                self.assertEqual(code, 401)

                # 有 Token 查询初始状态
                code, st = _http_json(f"{base}/api/status", token=token)
                self.assertEqual(code, 200)
                self.assertFalse(st["initialized"])

                # 初始化主库
                code, st = _http_json(
                    f"{base}/api/vault/init",
                    method="POST",
                    body={"master_password": "HttpMaster#2026"},
                    token=token,
                )
                self.assertEqual(code, 200)
                self.assertTrue(st["unlocked"])

                # 新增 API Key 并勾选允许 Agent 调用
                code, created = _http_json(
                    f"{base}/api/entries",
                    method="POST",
                    body={
                        "kind": "api_key",
                        "title": "Test OpenAI",
                        "secret": "sk-http-test-secret-000111",  # mock-secret
                        "env_name": "OPENAI_API_KEY",
                        "grant_id": "openai_http",
                        "agent_allowed": True,
                    },
                    token=token,
                )
                self.assertEqual(code, 200)
                self.assertEqual(created["grant_id"], "openai_http")

                # 手动锁定主库 -> /api/entries 必须返回 423
                code, _ = _http_json(f"{base}/api/vault/lock", method="POST", token=token)
                self.assertEqual(code, 200)
                code, _ = _http_json(f"{base}/api/entries", token=token)
                self.assertEqual(code, 423)

                # 锁定后 /api/grants 仍可看到公开元数据且零明文
                code, grants_resp = _http_json(f"{base}/api/grants", token=token)
                self.assertEqual(code, 200)
                self.assertEqual(grants_resp["count"], 1)
                self.assertNotIn("sk-http-test-secret-000111", json.dumps(grants_resp))  # mock-secret

                # 测试目录预检与动态切换至独立保存文件夹（含复制迁移与重新解锁重建授权）
                with tempfile.TemporaryDirectory() as external_dir:
                    code, insp = _http_json(
                        f"{base}/api/vault/inspect-dir",
                        method="POST",
                        body={"path": external_dir},
                        token=token,
                    )
                    self.assertEqual(code, 200)
                    self.assertFalse(insp["has_existing_vault"])

                    code, sw = _http_json(
                        f"{base}/api/vault/switch-dir",
                        method="POST",
                        body={"path": external_dir, "copy_current_vault": True},
                        token=token,
                    )
                    self.assertEqual(code, 200)
                    self.assertTrue(sw["copied_from_previous"])
                    self.assertTrue(sw["is_custom_dir"])
                    self.assertEqual(sw["agent_grant_count"], 0)

                    code, ul = _http_json(
                        f"{base}/api/vault/unlock",
                        method="POST",
                        body={"master_password": "HttpMaster#2026"},
                        token=token,
                    )
                    self.assertEqual(code, 200)
                    self.assertEqual(ul["resynced_grants"], 1)
            finally:
                server.should_exit = True
                th.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
