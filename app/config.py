"""LocalVault 路径、配置与基础常量管理。"""

from __future__ import annotations

import contextlib
import json
import os
import re
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import urlsplit, urlunsplit

MAX_ATTACHMENT_BYTES = 25 * 1024 * 1024
MIN_NEW_MASTER_PASSWORD_LEN = 10

VALID_KINDS = ("password", "api_key", "network_config")

KIND_TO_GROUP = {
    "password": "Passwords",
    "api_key": "API Keys",
    "network_config": "Network Configs",
}

GROUP_TO_KIND = {v: k for k, v in KIND_TO_GROUP.items()}

TEXT_CONFIG_EXTENSIONS = {
    ".yaml",
    ".yml",
    ".conf",
    ".json",
    ".toml",
    ".ini",
    ".txt",
    ".env",
    ".ovpn",
    ".cfg",
    ".pem",
    ".pub",
    ".sh",
    ".ps1",
    ".xml",
    ".properties",
}

DEFAULT_CONFIG: dict[str, Any] = {
    "server": {
        "host": "127.0.0.1",
        "port": 18923,
    },
    "security": {
        "auto_lock_minutes": 15,
        "clipboard_clear_seconds": 15,
    },
    "vault": {
        "dir": "",
        "filename": "vault.kdbx",
    },
}


@dataclass(frozen=True)
class VaultPaths:
    root: Path
    vault_dir: Path
    vault_file: Path
    runtime_dir: Path
    grants_dir: Path
    grants_manifest: Path
    ephemeral_dir: Path
    adapters_generated_dir: Path
    server_pid_file: Path
    config_local_file: Path
    master_rules_file: Path
    web_dir: Path


def resolve_root(explicit_root: Path | str | None = None) -> Path:
    """解析项目根目录：显式参数 > 环境变量 LOCAL_VAULT_ROOT > 当前代码所在上级目录。"""
    if explicit_root is not None:
        return Path(explicit_root).resolve()
    env_root = os.environ.get("LOCAL_VAULT_ROOT")
    if env_root:
        return Path(env_root).resolve()
    return Path(__file__).resolve().parent.parent


def build_paths(
    root: Path | str | None = None,
    vault_dir: Path | str | None = None,
    vault_filename: str | None = None,
) -> VaultPaths:
    root_path = resolve_root(root)
    config_local_file = root_path / "config.local.json"

    # 读取本机配置中的保存层目录设置（仅存本机，被 .gitignore 彻底隔离）
    local_vault_dir = ""
    local_vault_filename = "vault.kdbx"
    if config_local_file.exists():
        try:
            raw_cfg = json.loads(config_local_file.read_text(encoding="utf-8"))
            if isinstance(raw_cfg, dict) and isinstance(raw_cfg.get("vault"), dict):
                local_vault_dir = str(raw_cfg["vault"].get("dir") or "").strip()
                if raw_cfg["vault"].get("filename"):
                    local_vault_filename = Path(str(raw_cfg["vault"]["filename"])).name
        except Exception:
            pass

    fname = Path(vault_filename).name if vault_filename else local_vault_filename

    # 保存目录优先级：显式参数 > 环境变量 LOCAL_VAULT_DATA_DIR > config.local.json > 默认 <root>/vault
    if vault_dir is not None and str(vault_dir).strip():
        resolved_vault_dir = Path(vault_dir).expanduser().resolve()
    elif os.environ.get("LOCAL_VAULT_DATA_DIR", "").strip():
        resolved_vault_dir = Path(os.environ["LOCAL_VAULT_DATA_DIR"].strip()).expanduser().resolve()
    elif local_vault_dir:
        resolved_vault_dir = Path(local_vault_dir).expanduser().resolve()
    else:
        resolved_vault_dir = (root_path / "vault").resolve()

    runtime_dir = root_path / "runtime"
    grants_dir = runtime_dir / "agent_grants"
    return VaultPaths(
        root=root_path,
        vault_dir=resolved_vault_dir,
        vault_file=resolved_vault_dir / fname,
        runtime_dir=runtime_dir,
        grants_dir=grants_dir,
        grants_manifest=grants_dir / "manifest.json",
        ephemeral_dir=runtime_dir / "ephemeral",
        adapters_generated_dir=root_path / "adapters" / "generated",
        server_pid_file=runtime_dir / "server.pid",
        config_local_file=config_local_file,
        master_rules_file=root_path / "MASTER_RULES.md",
        web_dir=Path(__file__).resolve().parent / "web",
    )


def ensure_dirs(paths: VaultPaths) -> None:
    for d in (
        paths.vault_dir,
        paths.runtime_dir,
        paths.grants_dir,
        paths.ephemeral_dir,
        paths.adapters_generated_dir,
    ):
        d.mkdir(parents=True, exist_ok=True)


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged = json.loads(json.dumps(base))
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(merged.get(k), dict):
            merged[k] = _deep_merge(merged[k], v)
        else:
            merged[k] = v
    return merged


def load_config(paths: VaultPaths) -> dict[str, Any]:
    cfg = json.loads(json.dumps(DEFAULT_CONFIG))
    base_config_file = paths.root / "config.json"
    if base_config_file.exists():
        try:
            base_cfg = json.loads(base_config_file.read_text(encoding="utf-8"))
            if isinstance(base_cfg, dict):
                cfg = _deep_merge(cfg, base_cfg)
        except Exception:
            pass
    if paths.config_local_file.exists():
        try:
            user_cfg = json.loads(paths.config_local_file.read_text(encoding="utf-8"))
            if isinstance(user_cfg, dict):
                cfg = _deep_merge(cfg, user_cfg)
        except Exception:
            pass
    # 强制本地回环地址，绝不允许暴露到局域网
    host = str(cfg.get("server", {}).get("host", "127.0.0.1")).strip().lower()
    if host not in ("127.0.0.1", "localhost"):
        cfg["server"]["host"] = "127.0.0.1"
    return cfg


def save_local_config(paths: VaultPaths, updates: dict[str, Any]) -> dict[str, Any]:
    """增量合并并原子写入本机 config.local.json（仅影响本机，不入 Git）。"""
    current: dict[str, Any] = {}
    if paths.config_local_file.exists():
        try:
            parsed = json.loads(paths.config_local_file.read_text(encoding="utf-8"))
            if isinstance(parsed, dict):
                current = parsed
        except Exception:
            current = {}
    merged = _deep_merge(current, updates)
    atomic_write_text(
        paths.config_local_file,
        json.dumps(merged, ensure_ascii=False, indent=2) + "\n",
    )
    return merged


def atomic_write_bytes(path: Path, data: bytes) -> None:
    """原子写入二进制文件，避免异常中断造成半写入损坏。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, path)
    except Exception:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass
        raise


def atomic_write_text(path: Path, text: str) -> None:
    atomic_write_bytes(path, text.encode("utf-8"))


def normalize_grant_id(raw: str) -> str:
    """将任意名称规范化为安全稳定的 grant_id（小写字母、数字、下划线、连字符）。"""
    text = re.sub(r"[^a-zA-Z0-9_-]+", "_", raw.strip().lower()).strip("_-")
    if not text or not text[0].isalnum():
        text = f"secret_{text}" if text else "secret"
    return text[:64]


def normalize_env_name(raw: str, fallback: str = "VAULT_SECRET") -> str:
    """规范化为合法的大写环境变量名。"""
    text = re.sub(r"[^a-zA-Z0-9_]+", "_", raw.strip().upper()).strip("_")
    if not text or not text[0].isalpha():
        text = f"VAULT_{text}" if text else fallback
    return text[:64]


def is_text_filename(filename: str) -> bool:
    return Path(filename).suffix.lower() in TEXT_CONFIG_EXTENSIONS


def sanitize_public_url(raw_url: str) -> str:
    """脱敏公开元数据中的 URL：剥离内嵌账密、查询参数与片段，仅保留 scheme://host[:port]/path。"""
    text = str(raw_url or "").strip()
    if not text:
        return ""
    try:
        parsed = urlsplit(text)
    except ValueError:
        return ""
    if not parsed.scheme or not parsed.hostname:
        return ""
    host = parsed.hostname
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    try:
        port = parsed.port
    except ValueError:
        port = None
    netloc = f"{host}:{port}" if port is not None else host
    return urlunsplit((parsed.scheme, netloc, parsed.path or "", "", ""))


@contextlib.contextmanager
def cross_process_lock(lock_file: Path, timeout_sec: float = 10.0) -> Iterator[None]:
    """跨进程互斥文件锁（Windows 使用 msvcrt.locking，其他平台使用 fcntl.flock）。"""
    lock_file.parent.mkdir(parents=True, exist_ok=True)
    with open(lock_file, "a+b") as fh:
        # 确保锁文件至少有 1 字节可供区间加锁
        fh.seek(0, os.SEEK_END)
        if fh.tell() == 0:
            fh.write(b"\0")
            fh.flush()

        deadline = time.monotonic() + max(0.5, float(timeout_sec))
        locked = False
        while True:
            try:
                fh.seek(0)
                if sys.platform == "win32":
                    import msvcrt

                    msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"等待跨进程锁超时: {lock_file.name}")
                time.sleep(0.03)
        try:
            yield
        finally:
            if locked:
                try:
                    fh.seek(0)
                    if sys.platform == "win32":
                        import msvcrt

                        msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                    else:
                        import fcntl

                        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                except OSError:
                    pass
