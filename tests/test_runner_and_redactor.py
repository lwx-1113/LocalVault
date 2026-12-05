"""测试 runner.py：shell=False 特殊字符无损注入、临时配置文件用完即焚、输出全量脱敏。"""

from __future__ import annotations

import base64
import sys
import tempfile
import unittest
from pathlib import Path

from app.config import build_paths
from app.grants import GrantStore
from app.runner import run_with_secrets


class TestRunnerAndRedactor(unittest.TestCase):
    def test_shell_false_special_chars_and_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            paths = build_paths(tmp)
            grants = GrantStore(paths)
            # 包含大量会被 cmd/shell 转义破坏的特殊字符
            tricky_secret = 'p@ss&word|123^$%!"\'<>;()_test_9981'

            grants.sync_env_grant(
                grant_id="tricky_key",
                entry_uuid="u-1",
                kind="api_key",
                title="特殊字符密钥测试",
                env_name="TRICKY_API_KEY",
                secret_value=tricky_secret,
            )

            # 子进程校验收到的字节长度与 SHA256，同时故意把明文与 Base64 分别打印到 stdout 与 stderr
            expected_b64 = base64.b64encode(tricky_secret.encode("utf-8")).decode("ascii")
            script = (
                "import os, sys, hashlib, base64\n"
                "v = os.environ['TRICKY_API_KEY']\n"
                "print('LEN=' + str(len(v)))\n"
                "print('SHA=' + hashlib.sha256(v.encode('utf-8')).hexdigest())\n"
                "print('LEAK_RAW=' + v)\n"
                "sys.stderr.write('LEAK_B64=' + base64.b64encode(v.encode('utf-8')).decode('ascii') + '\\n')\n"
            )

            res = run_with_secrets(
                paths,
                grants,
                command=sys.executable,
                args=["-c", script],
                secret_ids=["tricky_key"],
            )

            import hashlib

            expected_sha = hashlib.sha256(tricky_secret.encode("utf-8")).hexdigest()
            self.assertTrue(res["ok"], msg=res["stderr"])
            self.assertIn(f"LEN={len(tricky_secret)}", res["stdout"])
            self.assertIn(f"SHA={expected_sha}", res["stdout"])
            # 明文与 Base64 均必须被脱敏替换，绝不能泄露
            self.assertNotIn(tricky_secret, res["stdout"])
            self.assertNotIn(expected_b64, res["stderr"])
            self.assertIn("[REDACTED:tricky_key]", res["stdout"])
            self.assertIn("[REDACTED:tricky_key]", res["stderr"])

    def test_ephemeral_network_config_injected_and_destroyed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            paths = build_paths(tmp)
            grants = GrantStore(paths)
            cfg_content = (
                "mixed-port: 7890\n"
                "proxies:\n"
                "  - name: hk-01\n"
                "    password: super-secret-proxy-pass-778899\n"
            ).encode("utf-8")

            grants.sync_file_grant(
                grant_id="clash_prod",
                entry_uuid="u-2",
                kind="network_config",
                title="Clash 原件",
                env_name="CLASH_CFG_FILE",
                filename="clash_prod.yaml",
                content_bytes=cfg_content,
            )

            script = (
                "import os, sys, pathlib\n"
                "p_env = pathlib.Path(os.environ['CLASH_CFG_FILE'])\n"
                "p_arg = pathlib.Path(sys.argv[1])\n"
                "assert p_env == p_arg and p_env.exists()\n"
                "text = p_env.read_text(encoding='utf-8')\n"
                "print('TEMP_PATH=' + str(p_env))\n"
                "print('HAS_PORT=' + str('7890' in text))\n"
                "print('LEAK_CFG=' + text)\n"
            )

            res = run_with_secrets(
                paths,
                grants,
                command=sys.executable,
                args=["-c", script, "{{vault_file:clash_prod}}"],
                file_ids=["clash_prod"],
            )

            self.assertTrue(res["ok"], msg=res["stderr"])
            self.assertIn("HAS_PORT=True", res["stdout"])
            # 配置文件中的敏感密码行必须被脱敏
            self.assertNotIn("super-secret-proxy-pass-778899", res["stdout"])

            # 验证临时目录与临时文件在执行后已彻底销毁
            temp_path_line = [ln for ln in res["stdout"].splitlines() if ln.startswith("TEMP_PATH=")][0]
            temp_file = Path(temp_path_line.split("=", 1)[1].strip())
            self.assertFalse(temp_file.exists())
            self.assertEqual(list(paths.ephemeral_dir.iterdir()), [])

    def test_minimal_env_url_redaction_allowlist_and_stale_cleanup(self) -> None:
        """高危 #1 & 中危 #3 回归：最小化环境变量隔离、URL 编码脱敏、程序白名单拦截、启动清理残留临时目录。"""
        import os
        from urllib.parse import quote

        from app.dpapi import cleanup_stale_ephemeral_dirs
        from app.runner import RunnerError

        with tempfile.TemporaryDirectory() as tmp:
            paths = build_paths(tmp)
            grants = GrantStore(paths)
            secret_val = "tok+val/abc=123456789"
            grants.sync_env_grant(
                grant_id="allowlisted_key",
                entry_uuid="u-3",
                kind="api_key",
                title="白名单测试",
                env_name="ALLOW_KEY",
                secret_value=secret_val,
                extra_env={"ALLOW_KEY_BASE_URL": "https://api.example.com/v1?api_key=extra_secret_7788"},
                allowed_commands=[sys.executable],
            )

            # 验证父进程敏感环境变量不会被透传给子进程，且 URL 编码与敏感 extra_env 均被脱敏
            old_val = os.environ.get("UNRELATED_HOST_SECRET")
            os.environ["UNRELATED_HOST_SECRET"] = "must_not_leak_to_child"
            try:
                script = (
                    "import os, urllib.parse\n"
                    "print('HAS_UNRELATED=' + str('UNRELATED_HOST_SECRET' in os.environ))\n"
                    "print('QUOTED=' + urllib.parse.quote(os.environ['ALLOW_KEY'], safe=''))\n"
                    "print('EXTRA=' + os.environ['ALLOW_KEY_BASE_URL'])\n"
                )
                res = run_with_secrets(
                    paths,
                    grants,
                    command=sys.executable,
                    args=["-c", script],
                    secret_ids=["allowlisted_key"],
                )
            finally:
                if old_val is None:
                    os.environ.pop("UNRELATED_HOST_SECRET", None)
                else:
                    os.environ["UNRELATED_HOST_SECRET"] = old_val

            self.assertTrue(res["ok"], msg=res["stderr"])
            self.assertIn("HAS_UNRELATED=False", res["stdout"])
            self.assertNotIn(quote(secret_val, safe=""), res["stdout"])
            self.assertNotIn("extra_secret_7788", res["stdout"])

            # 零授权调用必须被拒绝
            with self.assertRaises(RunnerError):
                run_with_secrets(paths, grants, command=sys.executable, args=["-c", "print(1)"])

            # 非白名单程序必须被拦截
            with self.assertRaises(RunnerError):
                run_with_secrets(
                    paths,
                    grants,
                    command="cmd.exe",
                    args=["/c", "echo hi"],
                    secret_ids=["allowlisted_key"],
                )

            # 启动清扫遗留临时目录
            stale = paths.ephemeral_dir / "run_stale_123456"
            stale.mkdir(parents=True, exist_ok=True)
            (stale / "leftover.yaml").write_text("secret: stale", encoding="utf-8")
            cleaned = cleanup_stale_ephemeral_dirs(paths.ephemeral_dir)
            self.assertEqual(cleaned, 1)
            self.assertFalse(stale.exists())


if __name__ == "__main__":
    unittest.main()
