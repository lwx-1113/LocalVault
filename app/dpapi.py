"""Windows 原生 DPAPI 加密封装与安全文件销毁工具。"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import getpass
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

_ENTROPY_BYTES = b"LocalVault-DPAPI-v1-Entropy"
_CRYPTPROTECT_UI_FORBIDDEN = 0x01


class DPAPIError(RuntimeError):
    """DPAPI 加解密异常。"""


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_char)),
    ]


def _make_blob(data: bytes) -> tuple[_DATA_BLOB, ctypes.Array | None]:
    if not data:
        return _DATA_BLOB(0, None), None
    buf = ctypes.create_string_buffer(data, len(data))
    return _DATA_BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf


def _ensure_windows() -> None:
    if sys.platform != "win32":
        raise DPAPIError("Windows DPAPI 仅支持 Windows 平台。")


def dpapi_encrypt(plaintext: bytes, entropy: bytes = _ENTROPY_BYTES) -> bytes:
    """使用当前 Windows 登录账户的 DPAPI 加密任意长度字节流（无 2.5KB 上限）。"""
    _ensure_windows()
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32

    in_blob, _in_buf = _make_blob(plaintext)
    ent_blob, _ent_buf = _make_blob(entropy)
    out_blob = _DATA_BLOB()

    ok = crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        "LocalVault Agent Grant",
        ctypes.byref(ent_blob) if entropy else None,
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        err = ctypes.get_last_error() or kernel32.GetLastError()
        raise DPAPIError(f"DPAPI 加密失败，Windows 错误码: {err}")

    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            kernel32.LocalFree(out_blob.pbData)


def dpapi_decrypt(ciphertext: bytes, entropy: bytes = _ENTROPY_BYTES) -> bytes:
    """使用当前 Windows 登录账户的 DPAPI 解密字节流。"""
    _ensure_windows()
    if not ciphertext:
        return b""
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32

    in_blob, _in_buf = _make_blob(ciphertext)
    ent_blob, _ent_buf = _make_blob(entropy)
    out_blob = _DATA_BLOB()

    ok = crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        ctypes.byref(ent_blob) if entropy else None,
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        err = ctypes.get_last_error() or kernel32.GetLastError()
        raise DPAPIError(f"DPAPI 解密失败（可能数据损坏或非同一 Windows 账户），错误码: {err}")

    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            kernel32.LocalFree(out_blob.pbData)


def secure_delete(path: Path, retries: int = 6, delay_sec: float = 0.15) -> bool:
    """
    先随机字节覆写再删除文件，并针对 Windows Defender 临时扫描句柄占用做短暂重试与异常兜底。
    返回 True 表示文件已不存在，False 表示重试耗尽后仍被占用（不会抛出致命异常）。
    """
    if not path.exists():
        return True

    for attempt in range(max(1, retries)):
        try:
            if path.is_file():
                try:
                    size = path.stat().st_size
                    if size > 0:
                        with open(path, "r+b") as f:
                            f.seek(0)
                            # 分块覆写，避免大文件占过多内存
                            remaining = size
                            while remaining > 0:
                                chunk = min(remaining, 65536)
                                f.write(os.urandom(chunk))
                                remaining -= chunk
                            f.flush()
                            os.fsync(f.fileno())
                except OSError:
                    # 若文件只读或暂时锁写，先尝试移除只读属性或直接 unlink
                    try:
                        os.chmod(path, 0o600)
                    except OSError:
                        pass
                path.unlink(missing_ok=True)
            if not path.exists():
                return True
        except OSError:
            pass
        if attempt + 1 < retries:
            time.sleep(delay_sec * (1 + attempt * 0.5))
    return not path.exists()


def secure_rmtree(dir_path: Path, retries: int = 6, delay_sec: float = 0.15) -> bool:
    """递归安全覆写删除临时目录，含 Windows Defender 占用重试与异常兜底。"""
    if not dir_path.exists():
        return True

    # 先安全覆写删除目录内所有文件
    for root, _dirs, files in os.walk(dir_path, topdown=False):
        for fname in files:
            secure_delete(Path(root) / fname, retries=retries, delay_sec=delay_sec)

    for attempt in range(max(1, retries)):
        try:
            shutil.rmtree(dir_path, ignore_errors=False)
            if not dir_path.exists():
                return True
        except OSError:
            pass
        if attempt + 1 < retries:
            time.sleep(delay_sec * (1 + attempt * 0.5))

    try:
        shutil.rmtree(dir_path, ignore_errors=True)
    except OSError:
        pass
    return not dir_path.exists()


def restrict_dir_to_current_user(dir_path: Path) -> bool:
    """收紧目录权限为仅当前登录用户可访问（Windows 使用 icacls，非 Windows 使用 chmod 0700）。"""
    try:
        dir_path.mkdir(parents=True, exist_ok=True)
        if sys.platform != "win32":
            os.chmod(dir_path, 0o700)
            return True
        user = os.environ.get("USERNAME") or getpass.getuser()
        if not user:
            return False
        domain = os.environ.get("USERDOMAIN", "").strip()
        principal = f"{domain}\\{user}" if domain else user
        creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        proc = subprocess.run(
            ["icacls", str(dir_path), "/inheritance:r", "/grant:r", f"{principal}:(OI)(CI)F"],
            shell=False,
            capture_output=True,
            timeout=5,
            creationflags=creation_flags,
        )
        return proc.returncode == 0
    except Exception:
        return False


def cleanup_stale_ephemeral_dirs(ephemeral_root: Path) -> int:
    """启动时安全清扫上次异常中断遗留的临时解密目录（run_*）。"""
    if not ephemeral_root.exists() or not ephemeral_root.is_dir():
        return 0
    cleaned = 0
    for child in list(ephemeral_root.iterdir()):
        if child.is_dir() and child.name.startswith("run_"):
            if secure_rmtree(child, retries=4, delay_sec=0.1):
                cleaned += 1
        elif child.is_file():
            if secure_delete(child, retries=4, delay_sec=0.1):
                cleaned += 1
    return cleaned
