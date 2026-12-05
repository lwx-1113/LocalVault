"""测试 Windows 原生 DPAPI 加解密、大体积配置文件支持、GrantStore 零明文与重试销毁。"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from app.config import build_paths
from app.dpapi import dpapi_decrypt, dpapi_encrypt, secure_delete, secure_rmtree
from app.grants import GrantNotFoundError, GrantStore


class TestDPAPIAndGrants(unittest.TestCase):
    def test_dpapi_roundtrip_and_large_config(self) -> None:
        special = "中文密钥-!@#$%^&*()_+|<>?\"'\\`~".encode("utf-8")
        enc = dpapi_encrypt(special)
        self.assertNotEqual(enc, special)
        self.assertEqual(dpapi_decrypt(enc), special)

        # 模拟 150KB 大型 Clash YAML（远超 Windows 凭据管理器 2.5KB 限制）
        large_yaml = ("proxies:\n  - name: node\n    server: 1.2.3.4\n    uuid: secret-uuid-123456\n" * 2500).encode("utf-8")
        self.assertGreater(len(large_yaml), 120_000)
        enc_large = dpapi_encrypt(large_yaml)
        self.assertEqual(dpapi_decrypt(enc_large), large_yaml)

    def test_grant_store_zero_plaintext_and_revoke(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            paths = build_paths(tmp)
            store = GrantStore(paths)
            secret_val = "sk-test-super-secret-value-998877"  # mock-secret

            store.sync_env_grant(
                grant_id="openai_main",
                entry_uuid="uuid-1",
                kind="api_key",
                title="OpenAI 主 Key",
                env_name="OPENAI_API_KEY",
                secret_value=secret_val,
                base_url="https://api.openai.com/v1",
                notes_public="日常开发使用",
            )

            # manifest.json 与 list_grants 绝对不能出现明文密钥
            manifest_raw = paths.grants_manifest.read_text(encoding="utf-8")
            self.assertNotIn(secret_val, manifest_raw)
            listed = store.list_grants()
            self.assertEqual(len(listed), 1)
            self.assertNotIn(secret_val, json.dumps(listed, ensure_ascii=False))

            # 内部解密可正常还原
            payload = store.resolve_payload_internal("openai_main")
            self.assertEqual(payload["value"], secret_val)

            # 撤销后 .dpapi 加密文件必须物理消失
            blob_path = paths.grants_dir / "openai_main.dpapi"
            self.assertTrue(blob_path.exists())
            self.assertTrue(store.revoke_grant("openai_main"))
            self.assertFalse(blob_path.exists())
            with self.assertRaises(GrantNotFoundError):
                store.resolve_payload_internal("openai_main")

    def test_secure_delete_retries_on_defender_lock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "temp_clash.yaml"
            target.write_bytes(b"secret: token_abc_1234567890")

            orig_unlink = Path.unlink
            attempts = {"count": 0}

            def flaky_unlink(self_path: Path, missing_ok: bool = False) -> None:
                attempts["count"] += 1
                if attempts["count"] <= 2:
                    raise PermissionError("Simulated Windows Defender transient scan lock")
                orig_unlink(self_path, missing_ok=missing_ok)

            with mock.patch.object(Path, "unlink", flaky_unlink):
                ok = secure_delete(target, retries=5, delay_sec=0.01)

            self.assertTrue(ok)
            self.assertFalse(target.exists())
            self.assertEqual(attempts["count"], 3)

            # 极端情况一直锁句柄时兜底返回 False 而不抛出异常
            locked_dir = Path(tmp) / "locked_dir"
            locked_dir.mkdir()
            (locked_dir / "a.conf").write_text("abc", encoding="utf-8")
            with mock.patch("app.dpapi.shutil.rmtree", side_effect=PermissionError("always locked")):
                with mock.patch.object(Path, "unlink", side_effect=PermissionError("always locked")):
                    # 不抛异常即符合兜底要求
                    self.assertFalse(secure_rmtree(locked_dir, retries=2, delay_sec=0.01))


if __name__ == "__main__":
    unittest.main()
