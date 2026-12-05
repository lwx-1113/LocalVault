"""测试标准 .kdbx 主库兼容、附件在线编辑历史留档、以及 15 分钟自动锁定与 DPAPI 解耦。"""

from __future__ import annotations

import tempfile
import time
import unittest

from pykeepass import PyKeePass

from app.config import build_paths
from app.grants import GrantStore
from app.vault_kdbx import KdbxVaultManager, VaultAuthError, VaultLockedError


class TestVaultKdbx(unittest.TestCase):
    def test_kdbx_standard_compatibility_and_history(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            paths = build_paths(tmp)
            grants = GrantStore(paths)
            mgr = KdbxVaultManager(paths, grants, auto_lock_minutes=15)

            mgr.init_vault("StrongPass#2026!")
            self.assertTrue(mgr.is_initialized())
            self.assertTrue(mgr.is_unlocked())

            # 1. 创建三类条目
            pwd_entry = mgr.create_entry(
                kind="password",
                title="GitHub 主账号",
                username="user@example.com",
                secret="GhPass!998877",
                agent_allowed=False,
            )
            api_entry = mgr.create_entry(
                kind="api_key",
                title="Gemini API",
                secret="gemini-secret-key-xyz-999",
                base_url="https://generativelanguage.googleapis.com",
                env_name="GEMINI_API_KEY",
                grant_id="gemini_main",
                notes_public="开发脚本调用",
                agent_allowed=True,
            )
            net_entry = mgr.create_entry(
                kind="network_config",
                title="FlClash 主订阅原件",
                grant_id="flclash_main",
                env_name="FLCLASH_CONFIG_PATH",
                agent_allowed=True,
            )

            # 2. 上传并在线微调网络配置文件，验证历史版本与 DPAPI 同步
            mgr.upload_attachment(net_entry["uuid"], "profile.yaml", b"port: 7890\nsecret: v1_token_secret\n")
            mgr.update_text_attachment(net_entry["uuid"], "profile.yaml", "port: 7891\nsecret: v2_token_secret\n")

            _, latest_bytes = mgr.read_attachment(net_entry["uuid"], "profile.yaml")
            self.assertIn(b"v2_token_secret", latest_bytes)

            hist = mgr.get_entry_history(net_entry["uuid"])
            self.assertGreaterEqual(len(hist), 2)

            # 验证 Layer 2 DPAPI 已同步最新文本配置
            file_payload = grants.resolve_payload_internal("flclash_main")
            self.assertEqual(file_payload["filename"], "profile.yaml")

            # 验证原生 PyKeePass 可直接打开（兼容官方 KeePassXC）
            raw_kp = PyKeePass(str(paths.vault_file), password="StrongPass#2026!")
            titles = {e.title for e in raw_kp.entries}
            self.assertIn("GitHub 主账号", titles)
            self.assertIn("Gemini API", titles)
            self.assertIn("FlClash 主订阅原件", titles)

            # 密码错误拒绝解锁
            mgr.lock()
            with self.assertRaises(VaultAuthError):
                mgr.unlock("WrongPassword")
            mgr.unlock("StrongPass#2026!")
            self.assertEqual(len(mgr.list_entries()), 3)

            # 取消勾选立即撤销 DPAPI 授权
            mgr.toggle_agent_grant(api_entry["uuid"], False)
            self.assertEqual([g["grant_id"] for g in grants.list_grants()], ["flclash_main"])
            mgr.delete_entry(pwd_entry["uuid"])

    def test_auto_lock_does_not_affect_dpapi_grants(self) -> None:
        """核心红线验证：15 分钟自动锁定仅清除 .kdbx 内存句柄，绝不影响后台已授权 DPAPI 调用。"""
        with tempfile.TemporaryDirectory() as tmp:
            paths = build_paths(tmp)
            grants = GrantStore(paths)
            mgr = KdbxVaultManager(paths, grants, auto_lock_minutes=15)

            mgr.init_vault("AutoLockTest#2026")
            mgr.create_entry(
                kind="api_key",
                title="OpenAI 测试",
                secret="sk-autolock-secret-556677",
                env_name="OPENAI_API_KEY",
                grant_id="openai_auto",
                agent_allowed=True,
            )

            # 模拟超过 15 分钟无操作
            mgr._last_activity = time.monotonic() - (16 * 60)
            self.assertFalse(mgr.is_unlocked())
            with self.assertRaises(VaultLockedError):
                mgr.list_entries()

            # 独立 GrantStore 在主库锁定后依然 100% 正常工作
            fresh_grants = GrantStore(paths)
            listed = fresh_grants.list_grants()
            self.assertEqual(len(listed), 1)
            self.assertEqual(listed[0]["grant_id"], "openai_auto")
            resolved = fresh_grants.resolve_payload_internal("openai_auto")
            self.assertEqual(resolved["value"], "sk-autolock-secret-556677")

    def test_switch_vault_dir_decoupling_and_cross_machine_resync(self) -> None:
        """验证程序层与保存层彻底解耦：切换目录防串权、接管已有目录解锁后自动重建 DPAPI 授权。"""
        with tempfile.TemporaryDirectory() as prog_a, tempfile.TemporaryDirectory() as sync_dir, tempfile.TemporaryDirectory() as prog_b:
            # 1. 在旧电脑程序目录 prog_a 中创建加密库并迁移到独立同步文件夹 sync_dir
            paths_a = build_paths(prog_a)
            grants_a = GrantStore(paths_a)
            mgr_a = KdbxVaultManager(paths_a, grants_a)
            mgr_a.init_vault("MigratePass#2026")
            mgr_a.create_entry(
                kind="api_key",
                title="Synced OpenAI",
                secret="sk-synced-across-pc-112233",
                env_name="OPENAI_API_KEY",
                grant_id="openai_sync",
                agent_allowed=True,
            )
            net = mgr_a.create_entry(
                kind="network_config",
                title="Synced Clash",
                grant_id="clash_sync",
                env_name="CLASH_PATH",
                agent_allowed=True,
            )
            mgr_a.upload_attachment(net["uuid"], "sync.yaml", b"port: 7890\nsecret: sync_token_999\n")

            # 复制迁移至独立保存目录 sync_dir，原授权应清空防串权
            sw = mgr_a.switch_vault_dir(sync_dir, copy_current_vault=True)
            self.assertTrue(sw["copied_from_previous"])
            self.assertFalse(sw["unlocked"])
            self.assertEqual(grants_a.list_grants(), [])

            # 确认同步文件夹中非常干净：只有 vault.kdbx，没有 runtime/ 或 .dpapi 污染
            from pathlib import Path

            sync_files = [p.name for p in Path(sync_dir).iterdir()]
            self.assertEqual(sync_files, ["vault.kdbx"])

            # 2. 模拟换了一台全新电脑 prog_b（空白 runtime），直接选择已有目录 sync_dir
            paths_b = build_paths(prog_b)
            grants_b = GrantStore(paths_b)
            mgr_b = KdbxVaultManager(paths_b, grants_b)

            insp = mgr_b.inspect_vault_dir(sync_dir)
            self.assertTrue(insp["has_existing_vault"])

            sw_b = mgr_b.switch_vault_dir(sync_dir)
            self.assertTrue(sw_b["initialized"])
            self.assertTrue(sw_b["is_custom_dir"])

            # 输入原主密码解锁 -> 自动用新电脑 DPAPI 全量重建 2 条 Agent 授权
            unlocked_b = mgr_b.unlock("MigratePass#2026")
            self.assertEqual(unlocked_b["resynced_grants"], 2)
            self.assertEqual(sorted(g["grant_id"] for g in grants_b.list_grants()), ["clash_sync", "openai_sync"])
            self.assertEqual(grants_b.resolve_payload_internal("openai_sync")["value"], "sk-synced-across-pc-112233")

            # 验证配置持久化：新进程重新 build_paths(prog_b) 自动指向 sync_dir
            reloaded_paths_b = build_paths(prog_b)
            self.assertEqual(reloaded_paths_b.vault_dir, Path(sync_dir).resolve())


if __name__ == "__main__":
    unittest.main()
