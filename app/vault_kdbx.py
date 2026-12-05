"""Layer 1: 标准 KeePass (.kdbx) 主库管理器，兼容官方 KeePassXC 无损打开。"""

from __future__ import annotations

import contextlib
import gc
import hashlib
import shutil
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from pykeepass import PyKeePass, create_database
from pykeepass.exceptions import CredentialsError

from .config import (
    GROUP_TO_KIND,
    KIND_TO_GROUP,
    MAX_ATTACHMENT_BYTES,
    MIN_NEW_MASTER_PASSWORD_LEN,
    VALID_KINDS,
    VaultPaths,
    build_paths,
    cross_process_lock,
    ensure_dirs,
    is_text_filename,
    normalize_env_name,
    normalize_grant_id,
    save_local_config,
)
from .grants import GrantStore


class VaultError(RuntimeError):
    """主库通用异常。"""


class VaultNotInitializedError(VaultError):
    """主库尚未初始化。"""


class VaultLockedError(VaultError):
    """主库当前处于锁定状态。"""


class VaultAuthError(VaultError):
    """主密码错误。"""


class KdbxVaultManager:
    """
    管理标准 .kdbx 加密主库：
    - 15 分钟无操作自动锁定仅清除内存中的 PyKeePass 句柄，绝不影响 Layer 2 DPAPI 后台 MCP 调用；
    - 勾选/更新“允许 Agent 调用”条目时自动同步 Layer 2 DPAPI 授权层，取消或删除条目立即物理撤销。
    """

    def __init__(self, paths: VaultPaths, grant_store: GrantStore, auto_lock_minutes: int = 15) -> None:
        self.paths = paths
        self.grant_store = grant_store
        self.auto_lock_seconds = max(60, int(auto_lock_minutes) * 60)
        self._lock = threading.RLock()
        self._plock_depth = 0
        self._kp: PyKeePass | None = None
        self._last_activity: float = 0.0
        self._loaded_fingerprint: tuple[int, int, str] | None = None
        self._lock_timer: threading.Timer | None = None
        ensure_dirs(self.paths)

    @contextlib.contextmanager
    def _locked(self) -> Iterator[None]:
        """线程 + 跨进程双重可重入互斥锁，防止桌面窗口与 MCP 服务并发覆盖 .kdbx 与授权层。"""
        with self._lock:
            if self._plock_depth == 0:
                lock_file = self.paths.runtime_dir / ".vault.lock"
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

    @staticmethod
    def _compute_fingerprint(path: Path) -> tuple[int, int, str] | None:
        if not path.is_file():
            return None
        try:
            st = path.stat()
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            return (int(st.st_mtime_ns), int(st.st_size), digest)
        except OSError:
            return None

    def _cancel_timer(self) -> None:
        timer = self._lock_timer
        self._lock_timer = None
        if timer is not None:
            try:
                timer.cancel()
            except Exception:
                pass

    def _clear_unlocked_state(self) -> None:
        self._cancel_timer()
        self._kp = None
        self._last_activity = 0.0
        self._loaded_fingerprint = None
        gc.collect()

    def _schedule_auto_lock_timer(self) -> None:
        self._cancel_timer()
        if self._kp is None:
            return
        remaining = max(0.2, self.auto_lock_seconds - max(0.0, time.monotonic() - self._last_activity))
        timer = threading.Timer(remaining, self._on_auto_lock_timeout)
        timer.daemon = True
        self._lock_timer = timer
        timer.start()

    def _on_auto_lock_timeout(self) -> None:
        with self._lock:
            if self._kp is not None and (time.monotonic() - self._last_activity) >= self.auto_lock_seconds:
                self._clear_unlocked_state()

    def _sync_paths_from_disk(self) -> bool:
        """检测是否被其他进程切换了保存目录；若发生切换则立即释放旧快照并切换至锁定态。"""
        fresh = build_paths(self.paths.root)
        if fresh.vault_file != self.paths.vault_file:
            self._clear_unlocked_state()
            self.paths = fresh
            self.grant_store.paths = fresh
            ensure_dirs(self.paths)
            return True
        return False

    def _reload_if_external_changed(self) -> None:
        """若磁盘上的 .kdbx 已被另一进程修改，自动热重载最新快照，杜绝旧快照覆盖已撤销授权。"""
        if self._kp is None:
            return
        disk_fp = self._compute_fingerprint(self.paths.vault_file)
        if disk_fp is None:
            self._clear_unlocked_state()
            raise VaultLockedError("加密主库文件已被移除或不可访问，请重新检查保存目录。")
        if self._loaded_fingerprint is not None and disk_fp == self._loaded_fingerprint:
            return
        pwd = getattr(self._kp, "password", None)
        if not pwd:
            self._clear_unlocked_state()
            raise VaultLockedError("加密主库已被其他窗口更新，请重新输入主密码解锁。")
        try:
            fresh_kp = PyKeePass(str(self.paths.vault_file), password=pwd)
            self._ensure_standard_groups(fresh_kp)
            self._kp = fresh_kp
            self._loaded_fingerprint = disk_fp
        except Exception as exc:
            self._clear_unlocked_state()
            raise VaultLockedError("加密主库已被外部修改，请重新输入主密码解锁。") from exc

    def _save_kp(self, kp: PyKeePass) -> None:
        kp.save()
        self._loaded_fingerprint = self._compute_fingerprint(self.paths.vault_file)

    def is_initialized(self) -> bool:
        return self.paths.vault_file.exists()

    def _check_auto_lock(self) -> None:
        if self._kp is not None:
            elapsed = time.monotonic() - self._last_activity
            if elapsed >= self.auto_lock_seconds:
                # 超时锁定仅清除主库内存句柄，绝不触碰 GrantStore
                self._clear_unlocked_state()

    def is_unlocked(self) -> bool:
        with self._lock:
            self._sync_paths_from_disk()
            self._check_auto_lock()
            return self._kp is not None

    def remaining_lock_seconds(self) -> int:
        with self._lock:
            self._sync_paths_from_disk()
            self._check_auto_lock()
            if self._kp is None:
                return 0
            rem = int(self.auto_lock_seconds - (time.monotonic() - self._last_activity))
            return max(0, rem)

    def _require_unlocked(self) -> PyKeePass:
        if self._sync_paths_from_disk():
            raise VaultLockedError("保险箱保存目录已在其他窗口切换，请重新输入主密码解锁。")
        self._check_auto_lock()
        if not self.is_initialized():
            raise VaultNotInitializedError("加密主库尚未初始化，请先设置主密码。")
        if self._kp is None:
            raise VaultLockedError("保险箱已锁定，请先输入主密码解锁。")
        self._reload_if_external_changed()
        self._last_activity = time.monotonic()
        self._schedule_auto_lock_timer()
        return self._kp

    def _ensure_standard_groups(self, kp: PyKeePass) -> dict[str, Any]:
        groups: dict[str, Any] = {}
        for kind, group_name in KIND_TO_GROUP.items():
            grp = kp.find_groups(name=group_name, first=True)
            if grp is None:
                grp = kp.add_group(kp.root_group, group_name)
            groups[kind] = grp
        return groups

    def init_vault(self, master_password: str) -> dict[str, Any]:
        """初始化全新标准 .kdbx 加密主库并进入解锁状态。"""
        if not master_password or len(master_password) < MIN_NEW_MASTER_PASSWORD_LEN:
            raise VaultError(f"主密码长度至少需要 {MIN_NEW_MASTER_PASSWORD_LEN} 位，建议使用字母、数字与符号组合。")
        with self._locked():
            self._sync_paths_from_disk()
            if self.is_initialized():
                raise VaultError("加密主库已存在，请直接输入主密码解锁。")
            ensure_dirs(self.paths)
            kp = create_database(str(self.paths.vault_file), password=master_password)
            self._ensure_standard_groups(kp)
            self._save_kp(kp)
            self._kp = kp
            self._last_activity = time.monotonic()
            self._schedule_auto_lock_timer()
            return self.status()

    def unlock(self, master_password: str) -> dict[str, Any]:
        """验证主密码并解锁主库至内存。"""
        with self._locked():
            self._sync_paths_from_disk()
            if not self.is_initialized():
                raise VaultNotInitializedError("加密主库尚未初始化。")
            try:
                kp = PyKeePass(str(self.paths.vault_file), password=master_password)
            except CredentialsError as exc:
                raise VaultAuthError("主密码不正确，请重试。") from exc
            except Exception as exc:
                raise VaultError(f"打开加密主库失败: {exc}") from exc
            self._ensure_standard_groups(kp)
            self._kp = kp
            self._loaded_fingerprint = self._compute_fingerprint(self.paths.vault_file)
            self._last_activity = time.monotonic()
            self._schedule_auto_lock_timer()
            # 解锁时自动用当前电脑的 Windows DPAPI 重建已勾选条目的授权层（换电脑无缝恢复）
            synced = self.resync_all_grants()
            st = self.status()
            st["resynced_grants"] = synced
            return st

    def resync_all_grants(self) -> int:
        """
        使用当前电脑的 Windows DPAPI 重新同步主库中所有标记『允许 Agent 调用』的条目。
        换电脑接管已有 .kdbx 文件夹并解锁后，自动清理旧残留并在新机秒级复活全部 Agent 授权。
        """
        with self._locked():
            kp = self._require_unlocked()
            self.grant_store.clear_all_grants()
            synced = 0
            for entry in kp.entries:
                allowed = (entry.get_custom_property("lv_agent_allowed") or "false").lower() == "true"
                if allowed:
                    self._sync_entry_grant(entry)
                    synced += 1
            return synced

    def inspect_vault_dir(self, target_dir: str | Path) -> dict[str, Any]:
        """预检目标保存文件夹：是否已存在 vault.kdbx，供切换前确认。"""
        raw = str(target_dir or "").strip()
        if not raw:
            raise VaultError("文件夹路径不能为空。")
        resolved = Path(raw).expanduser().resolve()
        if resolved.exists() and not resolved.is_dir():
            raise VaultError("目标路径不是文件夹，请选择一个目录。")
        vault_file = resolved / self.paths.vault_file.name
        return {
            "vault_dir": str(resolved),
            "vault_path": str(vault_file),
            "dir_exists": resolved.exists(),
            "has_existing_vault": vault_file.is_file(),
            "is_current": resolved == self.paths.vault_dir.resolve(),
        }

    def switch_vault_dir(self, target_dir: str | Path, *, copy_current_vault: bool = False) -> dict[str, Any]:
        """
        动态切换保存层文件夹（程序层与保存层彻底解耦）：
        - 若目标文件夹已有 vault.kdbx，直接接管并切至锁定态等待输入主密码解锁；
        - 若目标文件夹为空且勾选 copy_current_vault=True，安全复制当前加密库至新目录；
        - 切换时清空本机旧库残留的 DPAPI 授权层，防止不同库之间串权。
        """
        info = self.inspect_vault_dir(target_dir)
        new_dir = Path(info["vault_dir"])

        with self._locked():
            old_vault_file = self.paths.vault_file
            new_vault_file = new_dir / old_vault_file.name
            new_dir.mkdir(parents=True, exist_ok=True)

            copied = False
            if copy_current_vault and old_vault_file.is_file() and not new_vault_file.exists():
                shutil.copy2(old_vault_file, new_vault_file)
                copied = True

            # 释放内存句柄并清除旧库授权层（防多库串权）
            self._clear_unlocked_state()
            self.grant_store.clear_all_grants()

            # 持久化到本机 config.local.json（被 .gitignore 忽略）
            save_local_config(
                self.paths,
                {
                    "vault": {
                        "dir": str(new_dir),
                        "filename": old_vault_file.name,
                    }
                },
            )
            self.paths = build_paths(self.paths.root, vault_dir=new_dir, vault_filename=old_vault_file.name)
            self.grant_store.paths = self.paths
            ensure_dirs(self.paths)

            st = self.status()
            st["copied_from_previous"] = copied
            st["has_existing_vault"] = self.is_initialized()
            return st

    def lock(self) -> dict[str, Any]:
        """立即锁定主库：仅释放内存中的 PyKeePass 句柄，不影响 DPAPI 授权层。"""
        with self._lock:
            self._clear_unlocked_state()
            return self.status()

    def status(self) -> dict[str, Any]:
        with self._lock:
            unlocked = self.is_unlocked()
            default_dir = (self.paths.root / "vault").resolve()
            return {
                "initialized": self.is_initialized(),
                "unlocked": unlocked,
                "remaining_lock_seconds": self.remaining_lock_seconds(),
                "auto_lock_minutes": self.auto_lock_seconds // 60,
                "vault_dir": str(self.paths.vault_dir),
                "vault_path": str(self.paths.vault_file),
                "is_custom_dir": self.paths.vault_dir.resolve() != default_dir,
                "agent_grant_count": len(self.grant_store.list_grants()),
            }

    def _entry_kind(self, entry) -> str:
        custom = entry.get_custom_property("lv_kind")
        if custom in VALID_KINDS:
            return custom
        grp_name = entry.group.name if entry.group else ""
        return GROUP_TO_KIND.get(grp_name, "password")

    def _serialize_entry(self, entry, *, include_secret: bool = False) -> dict[str, Any]:
        kind = self._entry_kind(entry)
        attachments_info = []
        for att in entry.attachments:
            raw = att.data or b""
            attachments_info.append(
                {
                    "filename": att.filename,
                    "size_bytes": len(raw),
                    "is_text": is_text_filename(att.filename),
                }
            )
        agent_allowed = (entry.get_custom_property("lv_agent_allowed") or "false").lower() == "true"
        grant_id = entry.get_custom_property("lv_grant_id") or normalize_grant_id(entry.title or str(entry.uuid))
        env_name = entry.get_custom_property("lv_env_name") or ""
        base_url = entry.get_custom_property("lv_base_url") or (entry.url or "")
        notes_public = entry.get_custom_property("lv_notes_public") or ""

        data: dict[str, Any] = {
            "uuid": str(entry.uuid),
            "kind": kind,
            "title": entry.title or "",
            "username": entry.username or "",
            "url": entry.url or "",
            "base_url": base_url,
            "env_name": env_name,
            "grant_id": grant_id,
            "agent_allowed": agent_allowed,
            "notes_public": notes_public,
            "notes": entry.notes or "",
            "has_secret": bool(entry.password),
            "attachments": attachments_info,
            "history_count": len(entry.history or []),
            "mtime": entry.mtime.isoformat() if entry.mtime else "",
            "ctime": entry.ctime.isoformat() if entry.ctime else "",
        }
        if include_secret:
            data["secret"] = entry.password or ""
        return data

    def _find_entry_or_raise(self, kp: PyKeePass, entry_uuid: str):
        for entry in kp.entries:
            if str(entry.uuid) == str(entry_uuid):
                return entry
        raise VaultError(f"未找到条目: {entry_uuid}")

    def _assert_grant_id_available(self, kp: PyKeePass, grant_id: str, exclude_uuid: str = "") -> None:
        gid = normalize_grant_id(grant_id)
        for other in kp.entries:
            if exclude_uuid and str(other.uuid) == str(exclude_uuid):
                continue
            other_allowed = (other.get_custom_property("lv_agent_allowed") or "false").lower() == "true"
            if not other_allowed:
                continue
            other_gid = normalize_grant_id(other.get_custom_property("lv_grant_id") or other.title or str(other.uuid))
            if other_gid == gid:
                raise VaultError(f"Agent 引用 ID '{gid}' 已被已授权条目「{other.title}」占用，请更换为不同的英文短名。")

    def _sync_entry_grant(self, entry) -> None:
        """根据条目的 lv_agent_allowed 标记实时同步或撤销 Layer 2 DPAPI 授权。"""
        entry_uuid = str(entry.uuid)
        allowed = (entry.get_custom_property("lv_agent_allowed") or "false").lower() == "true"
        kind = self._entry_kind(entry)
        grant_id = normalize_grant_id(entry.get_custom_property("lv_grant_id") or entry.title or entry_uuid)
        allowed_commands = entry.get_custom_property("lv_allowed_commands") or ""

        # 先清除同一 UUID 旧的 grant_id（防止改名残留）
        existing = self.grant_store.list_grants()
        for item in existing:
            if item.get("entry_uuid") == entry_uuid and item.get("grant_id") != grant_id:
                self.grant_store.revoke_grant(item["grant_id"])

        if not allowed:
            self.grant_store.revoke_by_entry_uuid(entry_uuid)
            return

        notes_public = entry.get_custom_property("lv_notes_public") or ""
        if kind == "network_config":
            if not entry.attachments:
                # 尚未上传配置文件附件时先撤销旧授权
                self.grant_store.revoke_by_entry_uuid(entry_uuid)
                return
            primary_att = entry.attachments[0]
            env_name = entry.get_custom_property("lv_env_name") or normalize_env_name(
                f"VAULT_FILE_{grant_id}"
            )
            self.grant_store.sync_file_grant(
                grant_id=grant_id,
                entry_uuid=entry_uuid,
                kind=kind,
                title=entry.title or grant_id,
                env_name=env_name,
                filename=primary_att.filename,
                content_bytes=primary_att.data or b"",
                notes_public=notes_public,
                allowed_commands=allowed_commands,
            )
        else:
            env_name = entry.get_custom_property("lv_env_name") or normalize_env_name(grant_id)
            base_url = entry.get_custom_property("lv_base_url") or (entry.url or "")
            extra_env: dict[str, str] = {}
            if kind == "api_key" and base_url:
                extra_env[f"{env_name}_BASE_URL"] = base_url
            self.grant_store.sync_env_grant(
                grant_id=grant_id,
                entry_uuid=entry_uuid,
                kind=kind,
                title=entry.title or grant_id,
                env_name=env_name,
                secret_value=entry.password or "",
                base_url=base_url,
                notes_public=notes_public,
                extra_env=extra_env,
                allowed_commands=allowed_commands,
            )

    def list_entries(self, kind: str | None = None, query: str | None = None) -> list[dict[str, Any]]:
        with self._locked():
            kp = self._require_unlocked()
            q = (query or "").strip().lower()
            results: list[dict[str, Any]] = []
            for entry in kp.entries:
                ekind = self._entry_kind(entry)
                if kind and ekind != kind:
                    continue
                item = self._serialize_entry(entry, include_secret=False)
                if q:
                    haystack = " ".join(
                        [
                            item["title"],
                            item["username"],
                            item["url"],
                            item["base_url"],
                            item["env_name"],
                            item["grant_id"],
                            item["notes_public"],
                            " ".join(a["filename"] for a in item["attachments"]),
                        ]
                    ).lower()
                    if q not in haystack:
                        continue
                results.append(item)
            results.sort(key=lambda x: x["mtime"], reverse=True)
            return results

    def get_entry(self, entry_uuid: str, *, include_secret: bool = True) -> dict[str, Any]:
        with self._locked():
            kp = self._require_unlocked()
            entry = self._find_entry_or_raise(kp, entry_uuid)
            return self._serialize_entry(entry, include_secret=include_secret)

    def create_entry(
        self,
        *,
        kind: str,
        title: str,
        username: str = "",
        secret: str = "",
        url: str = "",
        base_url: str = "",
        env_name: str = "",
        grant_id: str = "",
        notes: str = "",
        notes_public: str = "",
        agent_allowed: bool = False,
        allowed_commands: str = "",
    ) -> dict[str, Any]:
        if kind not in VALID_KINDS:
            raise VaultError(f"不支持的条目分类: {kind}")
        if not title.strip():
            raise VaultError("标题不能为空。")

        with self._locked():
            kp = self._require_unlocked()
            groups = self._ensure_standard_groups(kp)
            target_group = groups[kind]

            gid = normalize_grant_id(grant_id or env_name or title)
            if agent_allowed:
                self._assert_grant_id_available(kp, gid)
            ename = normalize_env_name(env_name, fallback=f"VAULT_FILE_{gid.upper()}" if kind == "network_config" else gid.upper()) if (env_name or kind != "password") else ""

            entry = kp.add_entry(
                target_group,
                title=title.strip(),
                username=username,
                password=secret,
                url=url or base_url,
                notes=notes,
                force_creation=True,
            )
            entry.set_custom_property("lv_kind", kind)
            entry.set_custom_property("lv_grant_id", gid)
            entry.set_custom_property("lv_env_name", ename)
            entry.set_custom_property("lv_base_url", base_url)
            entry.set_custom_property("lv_notes_public", notes_public)
            entry.set_custom_property("lv_agent_allowed", "true" if agent_allowed else "false")
            if allowed_commands:
                entry.set_custom_property("lv_allowed_commands", str(allowed_commands).strip())
            self._save_kp(kp)

            self._sync_entry_grant(entry)
            return self._serialize_entry(entry, include_secret=True)

    def update_entry(
        self,
        entry_uuid: str,
        *,
        title: str | None = None,
        username: str | None = None,
        secret: str | None = None,
        url: str | None = None,
        base_url: str | None = None,
        env_name: str | None = None,
        grant_id: str | None = None,
        notes: str | None = None,
        notes_public: str | None = None,
        agent_allowed: bool | None = None,
        allowed_commands: str | None = None,
    ) -> dict[str, Any]:
        with self._locked():
            kp = self._require_unlocked()
            entry = self._find_entry_or_raise(kp, entry_uuid)

            next_allowed = (
                bool(agent_allowed)
                if agent_allowed is not None
                else (entry.get_custom_property("lv_agent_allowed") or "false").lower() == "true"
            )
            next_gid = normalize_grant_id(
                grant_id
                if (grant_id is not None and grant_id.strip())
                else (entry.get_custom_property("lv_grant_id") or (title if (title is not None and title.strip()) else entry.title) or str(entry.uuid))
            )
            if next_allowed:
                self._assert_grant_id_available(kp, next_gid, exclude_uuid=str(entry.uuid))

            # 修改前先写入标准 .kdbx 历史记录
            entry.save_history()

            if title is not None and title.strip():
                entry.title = title.strip()
            if username is not None:
                entry.username = username
            if secret is not None:
                entry.password = secret
            if url is not None:
                entry.url = url
            if base_url is not None:
                entry.set_custom_property("lv_base_url", base_url)
                if not entry.url and base_url:
                    entry.url = base_url
            if grant_id is not None and grant_id.strip():
                entry.set_custom_property("lv_grant_id", normalize_grant_id(grant_id))
            if env_name is not None:
                cleaned = normalize_env_name(env_name) if env_name.strip() else ""
                entry.set_custom_property("lv_env_name", cleaned)
            if notes is not None:
                entry.notes = notes
            if notes_public is not None:
                entry.set_custom_property("lv_notes_public", notes_public)
            if agent_allowed is not None:
                entry.set_custom_property("lv_agent_allowed", "true" if agent_allowed else "false")
            if allowed_commands is not None:
                entry.set_custom_property("lv_allowed_commands", str(allowed_commands).strip())

            entry.touch(modify=True)
            self._save_kp(kp)
            self._sync_entry_grant(entry)
            return self._serialize_entry(entry, include_secret=True)

    def toggle_agent_grant(self, entry_uuid: str, allowed: bool) -> dict[str, Any]:
        return self.update_entry(entry_uuid, agent_allowed=allowed)

    def delete_entry(self, entry_uuid: str) -> bool:
        with self._locked():
            kp = self._require_unlocked()
            entry = self._find_entry_or_raise(kp, entry_uuid)
            self.grant_store.revoke_by_entry_uuid(str(entry.uuid))
            kp.delete_entry(entry)
            self._save_kp(kp)
            return True

    def upload_attachment(self, entry_uuid: str, filename: str, data: bytes) -> dict[str, Any]:
        clean_name = Path(filename).name
        if not clean_name:
            raise VaultError("文件名无效。")
        if len(data) > MAX_ATTACHMENT_BYTES:
            raise VaultError(f"单个附件大小不能超过 {MAX_ATTACHMENT_BYTES // (1024 * 1024)} MB。")
        with self._locked():
            kp = self._require_unlocked()
            entry = self._find_entry_or_raise(kp, entry_uuid)
            entry.save_history()

            # 若同名附件已存在则先移除引用再写入新版
            for existing in list(entry.attachments):
                if existing.filename == clean_name:
                    entry.delete_attachment(existing)

            bin_id = kp.add_binary(data)
            entry.add_attachment(bin_id, clean_name)
            entry.touch(modify=True)
            self._save_kp(kp)
            self._sync_entry_grant(entry)
            return self._serialize_entry(entry, include_secret=False)

    def read_attachment(self, entry_uuid: str, filename: str) -> tuple[str, bytes]:
        clean_name = Path(filename).name
        with self._locked():
            kp = self._require_unlocked()
            entry = self._find_entry_or_raise(kp, entry_uuid)
            for att in entry.attachments:
                if att.filename == clean_name:
                    return att.filename, bytes(att.data or b"")
            raise VaultError(f"未找到附件: {clean_name}")

    def update_text_attachment(self, entry_uuid: str, filename: str, content_text: str) -> dict[str, Any]:
        """在线微调文本类网络配置文件原件，自动写入 .kdbx 历史版本并同步 DPAPI 授权层。"""
        encoded = content_text.encode("utf-8")
        if len(encoded) > MAX_ATTACHMENT_BYTES:
            raise VaultError(f"文本内容大小不能超过 {MAX_ATTACHMENT_BYTES // (1024 * 1024)} MB。")
        return self.upload_attachment(entry_uuid, filename, encoded)

    def delete_attachment(self, entry_uuid: str, filename: str) -> dict[str, Any]:
        clean_name = Path(filename).name
        with self._locked():
            kp = self._require_unlocked()
            entry = self._find_entry_or_raise(kp, entry_uuid)
            entry.save_history()
            removed = False
            for att in list(entry.attachments):
                if att.filename == clean_name:
                    entry.delete_attachment(att)
                    removed = True
            if not removed:
                raise VaultError(f"未找到附件: {clean_name}")
            entry.touch(modify=True)
            self._save_kp(kp)
            self._sync_entry_grant(entry)
            return self._serialize_entry(entry, include_secret=False)

    def get_entry_history(self, entry_uuid: str) -> list[dict[str, Any]]:
        with self._locked():
            kp = self._require_unlocked()
            entry = self._find_entry_or_raise(kp, entry_uuid)
            items = []
            for idx, hist in enumerate(entry.history or []):
                items.append(
                    {
                        "index": idx,
                        "title": hist.title or "",
                        "mtime": hist.mtime.isoformat() if hist.mtime else "",
                        "attachments": [a.filename for a in hist.attachments],
                    }
                )
            items.reverse()
            return items

    def export_backup_bytes(self) -> tuple[str, bytes]:
        with self._locked():
            self._require_unlocked()
            ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
            return f"vault_backup_{ts}.kdbx", self.paths.vault_file.read_bytes()
