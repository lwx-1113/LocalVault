"""安全子进程执行器：shell=False 列表传参、环境变量注入、临时配置用完即焚与输出自动脱敏。"""

from __future__ import annotations

import base64
import os
import shutil
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any

from .config import VaultPaths, ensure_dirs, normalize_env_name, normalize_grant_id, sanitize_public_url
from .dpapi import restrict_dir_to_current_user, secure_rmtree
from .grants import GrantStore
from .redactor import OutputRedactor

MAX_OUTPUT_CHARS = 256 * 1024

# 仅继承子进程运行必需的基础系统环境变量，严禁整包透传父进程无关敏感变量
_SAFE_BASE_ENV_KEYS = {
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "SYSTEMDRIVE",
    "WINDIR",
    "COMSPEC",
    "TEMP",
    "TMP",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "APPDATA",
    "LOCALAPPDATA",
    "PROGRAMDATA",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "COMMONPROGRAMFILES",
    "COMMONPROGRAMFILES(X86)",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
    "OS",
    "USERNAME",
    "USERDOMAIN",
    "LANG",
    "LC_ALL",
    "TERM",
    "COLORTERM",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "ALL_PROXY",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS",
    "PYTHONHOME",
    "VIRTUAL_ENV",
    "GIT_EXEC_PATH",
}


class RunnerError(RuntimeError):
    """安全执行器参数或调用异常。"""


def _build_minimal_env() -> dict[str, str]:
    env: dict[str, str] = {}
    for k, v in os.environ.items():
        if k.upper() in _SAFE_BASE_ENV_KEYS:
            env[k] = v
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def _command_matches_allowlist(command: str, allowed_commands: list[str]) -> bool:
    if not allowed_commands:
        return True
    cmd_path = Path(command)
    resolved_cmd = shutil.which(command) or str(cmd_path)
    try:
        resolved_norm = str(Path(resolved_cmd).resolve()).lower()
    except OSError:
        resolved_norm = resolved_cmd.lower()
    cmd_name = Path(resolved_cmd).name.lower()
    cmd_stem = Path(resolved_cmd).stem.lower()

    for rule in allowed_commands:
        raw = str(rule or "").strip()
        if not raw:
            continue
        if ("\\" in raw) or ("/" in raw) or (":" in raw):
            try:
                if str(Path(raw).resolve()).lower() == resolved_norm:
                    return True
            except OSError:
                if raw.lower() == resolved_norm:
                    return True
        else:
            rlow = raw.lower()
            if cmd_name == rlow or cmd_stem == rlow or (rlow.endswith(".exe") and cmd_name == rlow):
                return True
    return False


def _kill_process_tree(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    if sys.platform == "win32":
        try:
            creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            subprocess.run(
                ["taskkill", "/T", "/F", "/PID", str(proc.pid)],
                shell=False,
                capture_output=True,
                timeout=5,
                creationflags=creation_flags,
            )
        except Exception:
            pass
    try:
        proc.kill()
    except OSError:
        pass


def _truncate_output(text: str, limit: int = MAX_OUTPUT_CHARS) -> tuple[str, bool]:
    if len(text) <= limit:
        return text, False
    suffix = f"\n[LocalVault: 输出超过 {limit} 字符已截断]"
    return text[: max(0, limit - len(suffix))] + suffix, True


def _parse_grant_spec(spec: str) -> tuple[str, str | None]:
    """解析 'grant_id' 或 'grant_id:TARGET_ENV_NAME'。"""
    text = spec.strip()
    if ":" in text:
        gid, env_override = text.split(":", 1)
        return normalize_grant_id(gid), normalize_env_name(env_override)
    return normalize_grant_id(text), None


def run_with_secrets(
    paths: VaultPaths,
    grant_store: GrantStore,
    *,
    command: str,
    args: list[str] | None = None,
    secret_ids: list[str] | None = None,
    file_ids: list[str] | None = None,
    cwd: str | Path | None = None,
    timeout_sec: int = 120,
) -> dict[str, Any]:
    """
    以 shell=False 列表传参方式安全运行子进程：
    - secret_ids: 仅将授权密钥注入子进程环境变量（内存传递，不落盘）；
    - file_ids: 解密网络配置原件至受限临时目录，将其路径注入环境变量并替换 {{vault_file:<id>}} 占位符；
    - 子进程输出（stdout/stderr）经过全量脱敏，严防敏感值回显至 Agent 上下文；
    - finally 中带重试机制随机覆写并删除临时目录，防止 Windows Defender 扫描锁句柄导致报错。
    """
    if not command or not str(command).strip():
        raise RunnerError("command 不能为空。")
    if not (secret_ids or file_ids):
        raise RunnerError("必须至少指定一个 secret_ids 或 file_ids 已授权条目。")

    cmd_list = [str(command).strip()] + [str(a) for a in (args or [])]
    timeout_clamped = max(1, min(int(timeout_sec), 600))
    work_dir = str(Path(cwd).resolve()) if cwd else None

    ensure_dirs(paths)
    env = _build_minimal_env()

    redactor = OutputRedactor()
    injected_env_names: list[str] = []
    injected_files_meta: list[dict[str, str]] = []
    file_placeholder_map: dict[str, str] = {}
    ephemeral_run_dir: Path | None = None

    try:
        # 1. 注入环境变量类密钥
        for raw_spec in (secret_ids or []):
            gid, env_override = _parse_grant_spec(raw_spec)
            payload = grant_store.resolve_payload_internal(gid)
            if payload.get("payload_type") != "env":
                raise RunnerError(f"授权项 '{gid}' 是文件类型，请改用 file_ids 参数注入。")

            allowed_cmds = payload.get("allowed_commands") or []
            if allowed_cmds and not _command_matches_allowlist(cmd_list[0], allowed_cmds):
                raise RunnerError(f"授权项 '{gid}' 仅允许被以下受信程序调用: {', '.join(allowed_cmds)}")

            target_env = env_override or payload["env_name"]
            secret_val = str(payload.get("value") or "")
            env[target_env] = secret_val
            injected_env_names.append(target_env)
            redactor.add_secret(gid, secret_val)

            for extra_k, extra_v in (payload.get("extra_env") or {}).items():
                if extra_v:
                    extra_str = str(extra_v)
                    env[str(extra_k)] = extra_str
                    injected_env_names.append(str(extra_k))
                    # 若附加变量与公开安全 URL 不同（例如含 token/query/账密或非 URL 敏感值），自动纳入脱敏
                    if extra_str != sanitize_public_url(extra_str):
                        redactor.add_secret(f"{gid}:{extra_k}", extra_str)

        # 2. 解密网络配置文件原件至受限临时目录（用完即焚）
        if file_ids:
            ephemeral_run_dir = paths.ephemeral_dir / f"run_{uuid.uuid4().hex[:12]}"
            ephemeral_run_dir.mkdir(parents=True, exist_ok=True)
            restrict_dir_to_current_user(ephemeral_run_dir)

            for raw_spec in file_ids:
                gid, env_override = _parse_grant_spec(raw_spec)
                payload = grant_store.resolve_payload_internal(gid)
                if payload.get("payload_type") != "file":
                    raise RunnerError(f"授权项 '{gid}' 是环境变量类型，请改用 secret_ids 参数注入。")

                allowed_cmds = payload.get("allowed_commands") or []
                if allowed_cmds and not _command_matches_allowlist(cmd_list[0], allowed_cmds):
                    raise RunnerError(f"授权项 '{gid}' 仅允许被以下受信程序调用: {', '.join(allowed_cmds)}")

                filename = Path(payload.get("filename") or f"{gid}.conf").name
                content_bytes = base64.b64decode(payload.get("content_b64") or "")
                target_file = ephemeral_run_dir / filename
                # 防止多个授权条目文件名冲突
                if target_file.exists():
                    target_file = ephemeral_run_dir / f"{gid}_{filename}"

                with open(target_file, "wb") as f:
                    f.write(content_bytes)
                    f.flush()
                    os.fsync(f.fileno())

                target_env = env_override or payload["env_name"]
                env[target_env] = str(target_file)
                injected_env_names.append(target_env)
                file_placeholder_map[f"{{{{vault_file:{gid}}}}}"] = str(target_file)
                injected_files_meta.append(
                    {
                        "grant_id": gid,
                        "env_name": target_env,
                        "filename": filename,
                    }
                )
                redactor.add_secret(gid, content_bytes)

        # 替换命令行参数中的 {{vault_file:<grant_id>}} 占位符
        if file_placeholder_map:
            resolved_cmd: list[str] = []
            for token in cmd_list:
                replaced = token
                for placeholder, real_path in file_placeholder_map.items():
                    if placeholder in replaced:
                        replaced = replaced.replace(placeholder, real_path)
                resolved_cmd.append(replaced)
            cmd_list = resolved_cmd

        # 3. 严格使用 shell=False 列表传参执行，超时时强杀整棵子进程树防孤儿占用临时文件
        try:
            proc = subprocess.Popen(
                cmd_list,
                cwd=work_dir,
                env=env,
                shell=False,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
        except FileNotFoundError as exc:
            raise RunnerError(f"找不到可执行程序: {cmd_list[0]} ({exc})") from exc

        try:
            out_bytes, err_bytes = proc.communicate(timeout=timeout_clamped)
            stdout_raw = (out_bytes or b"").decode("utf-8", errors="replace")
            stderr_raw = (err_bytes or b"").decode("utf-8", errors="replace")
            exit_code = int(proc.returncode or 0)
            timed_out = False
        except subprocess.TimeoutExpired:
            _kill_process_tree(proc)
            try:
                out_bytes, err_bytes = proc.communicate(timeout=5)
            except Exception:
                out_bytes, err_bytes = b"", b""
            stdout_raw = (out_bytes or b"").decode("utf-8", errors="replace")
            stderr_raw = (err_bytes or b"").decode("utf-8", errors="replace")
            stderr_raw = (stderr_raw + f"\n[LocalVault] 命令执行超过 {timeout_clamped} 秒已强制终止进程树。").strip()
            exit_code = -1
            timed_out = True

        ephemeral_cleaned = True
        cleanup_warning = ""
        if ephemeral_run_dir is not None and ephemeral_run_dir.exists():
            ephemeral_cleaned = secure_rmtree(ephemeral_run_dir, retries=6, delay_sec=0.15)
            ephemeral_run_dir = None
            if not ephemeral_cleaned:
                cleanup_warning = "警告：临时解密配置文件未能彻底销毁（可能仍被子进程或安全软件占用），请检查并清理 runtime/ephemeral 目录。"
                stderr_raw = (stderr_raw + f"\n[LocalVault] {cleanup_warning}").strip()

        stdout_clean, stdout_truncated = _truncate_output(redactor.redact(stdout_raw))
        stderr_clean, stderr_truncated = _truncate_output(redactor.redact(stderr_raw))

        return {
            "ok": exit_code == 0 and not timed_out and ephemeral_cleaned,
            "exit_code": exit_code,
            "timed_out": timed_out,
            "injected_env_names": sorted(set(injected_env_names)),
            "injected_files": injected_files_meta,
            "stdout": stdout_clean,
            "stderr": stderr_clean,
            "output_truncated": stdout_truncated or stderr_truncated,
            "ephemeral_cleaned": ephemeral_cleaned,
            "cleanup_warning": cleanup_warning,
        }
    finally:
        if ephemeral_run_dir is not None and ephemeral_run_dir.exists():
            secure_rmtree(ephemeral_run_dir, retries=6, delay_sec=0.15)
