"""Layer 2: Windows DPAPI 授权同步层（完全独立于 .kdbx 内存解锁状态）。"""

from __future__ import annotations

import base64
import contextlib
import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from .config import (
    VaultPaths,
    atomic_write_bytes,
    atomic_write_text,
    cross_process_lock,
    ensure_dirs,
    normalize_env_name,
    normalize_grant_id,
    sanitize_public_url,
)
from .dpapi import dpapi_decrypt, dpapi_encrypt, secure_delete


class GrantNotFoundError(KeyError):
    """未找到对应的 Agent 授权条目。"""


class GrantConflictError(ValueError):
    """不同主库条目试图占用同一个 grant_id 时抛出，防止静默换绑。"""


def _normalize_allowed_commands(raw: list[str] | str | None) -> list[str]:
    if not raw:
        return []
    if isinstance(raw, str):
        items = [part.strip() for part in raw.replace(";", ",").split(",")]
    else:
        items = [str(part).strip() for part in raw]
    seen: set[str] = set()
    cleaned: list[str] = []
    for item in items:
        if not item:
            continue
        key = item.lower()
        if key not in seen:
            seen.add(key)
            cleaned.append(item)
    return cleaned


class GrantStore:
    """
    管理已授权给 Agent 的条目：
    - manifest.json 仅存公开元数据（键名、类型、建议环境变量名、脱敏 URL、文件名、公开备注），绝不存明文；
    - <grant_id>.dpapi 以 Windows 原生 DPAPI 加密存储真实值或配置文件字节流；
    - 通过跨进程文件锁保护读写，防止桌面端与 MCP 服务并发覆盖。
    """

    def __init__(self, paths: VaultPaths) -> None:
        self.paths = paths
        self._lock = threading.RLock()
        self._plock_depth = 0
        ensure_dirs(self.paths)

    @contextlib.contextmanager
    def _locked(self) -> Iterator[None]:
        with self._lock:
            if self._plock_depth == 0:
                lock_file = self.paths.grants_dir / ".grants.lock"
                with cross_process_lock(lock_file):
                    self._plock_depth += 1
                    try:
                        yield
                    finally:
                        self._plock_depth -= 1
            else:
                self._plock_depth += 1
                try:
                    yield
                finally:
                    self._plock_depth -= 1

    def _load_manifest(self) -> dict[str, dict[str, Any]]:
        if not self.paths.grants_manifest.exists():
            return {}
        try:
            raw = json.loads(self.paths.grants_manifest.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                return raw
        except Exception:
            pass
        return {}

    def _save_manifest(self, data: dict[str, dict[str, Any]]) -> None:
        ensure_dirs(self.paths)
        atomic_write_text(
            self.paths.grants_manifest,
            json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        )

    def _blob_path(self, grant_id: str) -> Path:
        safe_id = normalize_grant_id(grant_id)
        return self.paths.grants_dir / f"{safe_id}.dpapi"

    def sync_env_grant(
        self,
        *,
        grant_id: str,
        entry_uuid: str,
        kind: str,
        title: str,
        env_name: str,
        secret_value: str,
        base_url: str = "",
        notes_public: str = "",
        extra_env: dict[str, str] | None = None,
        allowed_commands: list[str] | str | None = None,
    ) -> dict[str, Any]:
        """同步一条环境变量类授权（如 API Key / 密码）。"""
        with self._locked():
            gid = normalize_grant_id(grant_id)
            ename = normalize_env_name(env_name, fallback=f"VAULT_{gid.upper()}")
            manifest = self._load_manifest()
            existing = manifest.get(gid)
            if existing and existing.get("entry_uuid") and existing.get("entry_uuid") != entry_uuid:
                raise GrantConflictError(
                    f"Agent 引用 ID '{gid}' 已被条目「{existing.get('title') or existing.get('entry_uuid')}」占用，禁止跨条目覆盖。"
                )

            cmds = _normalize_allowed_commands(allowed_commands)
            payload = {
                "payload_type": "env",
                "env_name": ename,
                "value": secret_value,
                "base_url": base_url,
                "extra_env": extra_env or {},
                "allowed_commands": cmds,
            }
            encrypted = dpapi_encrypt(json.dumps(payload, ensure_ascii=False).encode("utf-8"))
            atomic_write_bytes(self._blob_path(gid), encrypted)

            meta = {
                "grant_id": gid,
                "entry_uuid": entry_uuid,
                "kind": kind,
                "payload_type": "env",
                "title": title,
                "env_name": ename,
                "base_url": sanitize_public_url(base_url),
                "filename": "",
                "notes_public": notes_public,
                "allowed_commands": cmds,
                "updated_at": datetime.now(timezone.utc).isoformat(),
            }
            manifest[gid] = meta
            self._save_manifest(manifest)
            return meta

    def sync_file_grant(
        self,
        *,
        grant_id: str,
        entry_uuid: str,
        kind: str,
        title: str,
        env_name: str,
        filename: str,
        content_bytes: bytes,
        notes_public: str = "",
        allowed_commands: list[str] | str | None = None,
    ) -> dict[str, Any]:
        """同步一条配置文件原件类授权（支持任意大小文本或二进制文件）。"""
        with self._locked():
            gid = normalize_grant_id(grant_id)
            ename = normalize_env_name(env_name, fallback=f"VAULT_FILE_{gid.upper()}")
            manifest = self._load_manifest()
            existing = manifest.get(gid)
            if existing and existing.get("entry_uuid") and existing.get("entry_uuid") != entry_uuid:
                raise GrantConflictError(
                    f"Agent 引用 ID '{gid}' 已被条目「{existing.get('title') or existing.get('entry_uuid')}」占用，禁止跨条目覆盖。"
                )

            cmds = _normalize_allowed_commands(allowed_commands)
            payload = {
                "payload_type": "file",
                "env_name": ename,
                "filename": Path(filename).name,
                "content_b64": base64.b64encode(content_bytes).decode("ascii"),
                "allowed_commands": cmds,
            }
            encrypted = dpapi_encrypt(json.dumps(payload, ensure_ascii=False).encode("utf-8"))
            atomic_write_bytes(self._blob_path(gid), encrypted)

            meta = {
                "grant_id": gid,
                "entry_uuid": entry_uuid,
                "kind": kind,
                "payload_type": "file",
                "title": title,
                "env_name": ename,
                "base_url": "",
                "filename": Path(filename).name,
                "file_size_bytes": len(content_bytes),
                "notes_public": notes_public,
                "allowed_commands": cmds,
                "updated_at": datetime.now(timezone.utc).isoformat(),
            }
            manifest[gid] = meta
            self._save_manifest(manifest)
            return meta

    def revoke_grant(self, grant_id: str) -> bool:
        """立即撤销授权并安全覆写删除对应的 DPAPI 加密载荷。"""
        with self._locked():
            gid = normalize_grant_id(grant_id)
            manifest = self._load_manifest()
            existed = gid in manifest
            if existed:
                manifest.pop(gid, None)
                self._save_manifest(manifest)
            blob = self._blob_path(gid)
            if blob.exists():
                secure_delete(blob)
                existed = True
            return existed

    def revoke_by_entry_uuid(self, entry_uuid: str) -> int:
        """按主库条目 UUID 撤销所有关联授权。"""
        with self._locked():
            manifest = self._load_manifest()
            targets = [gid for gid, meta in manifest.items() if meta.get("entry_uuid") == entry_uuid]
            for gid in targets:
                self.revoke_grant(gid)
            return len(targets)

    def clear_all_grants(self) -> int:
        """彻底清空本机所有 DPAPI 授权载荷与清单（用于切换独立保险箱目录防串权，或跨机重建前清理）。"""
        with self._locked():
            count = 0
            if self.paths.grants_dir.exists():
                for blob in list(self.paths.grants_dir.glob("*.dpapi")):
                    secure_delete(blob)
                    count += 1
            self._save_manifest({})
            return count

    def list_grants(self, kind: str | None = None) -> list[dict[str, Any]]:
        """列出所有已授权给 Agent 的元数据（严格零明文）。"""
        with self._locked():
            manifest = self._load_manifest()
            items: list[dict[str, Any]] = []
            for gid in sorted(manifest.keys()):
                meta = dict(manifest[gid])
                if kind and meta.get("kind") != kind:
                    continue
                if meta.get("base_url"):
                    meta["base_url"] = sanitize_public_url(meta["base_url"])
                meta["blob_present"] = self._blob_path(gid).exists()
                items.append(meta)
            return items

    def get_grant_meta(self, grant_id: str) -> dict[str, Any]:
        with self._locked():
            gid = normalize_grant_id(grant_id)
            manifest = self._load_manifest()
            if gid not in manifest:
                raise GrantNotFoundError(f"未找到已授权的条目: {grant_id}")
            meta = dict(manifest[gid])
            if meta.get("base_url"):
                meta["base_url"] = sanitize_public_url(meta["base_url"])
            meta["blob_present"] = self._blob_path(gid).exists()
            return meta

    def resolve_payload_internal(self, grant_id: str) -> dict[str, Any]:
        """
        仅供本机执行器（runner.py）内部调用：解密 DPAPI 载荷用于子进程注入。
        严禁任何 MCP/CLI 接口直接向外部返回此函数的结果！
        """
        with self._locked():
            gid = normalize_grant_id(grant_id)
            meta = self.get_grant_meta(gid)
            blob = self._blob_path(gid)
            if not blob.exists():
                raise GrantNotFoundError(f"授权载荷文件缺失: {gid}")
            raw = dpapi_decrypt(blob.read_bytes())
            payload = json.loads(raw.decode("utf-8"))
            payload["grant_id"] = gid
            payload["meta"] = meta
            return payload
