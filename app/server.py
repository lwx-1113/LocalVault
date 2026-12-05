"""LocalVault 本地管理面板 FastAPI 服务（仅绑定 127.0.0.1 + 随机 Session Token 防 CSRF）。"""

from __future__ import annotations

import os
import secrets
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

from urllib.parse import urlsplit

from fastapi import Cookie, Depends, FastAPI, File, Header, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import __version__
from .bridge import AgentBridge
from .config import MAX_ATTACHMENT_BYTES, VaultPaths, build_paths, load_config
from .dpapi import cleanup_stale_ephemeral_dirs
from .grants import GrantConflictError, GrantStore
from .vault_kdbx import (
    KdbxVaultManager,
    VaultAuthError,
    VaultError,
    VaultLockedError,
    VaultNotInitializedError,
)


class PasswordPayload(BaseModel):
    master_password: str = Field(..., min_length=1)


class EntryCreatePayload(BaseModel):
    kind: str = Field(..., pattern="^(password|api_key|network_config)$")
    title: str = Field(..., min_length=1)
    username: str = ""
    secret: str = ""
    url: str = ""
    base_url: str = ""
    env_name: str = ""
    grant_id: str = ""
    notes: str = ""
    notes_public: str = ""
    agent_allowed: bool = False
    allowed_commands: str = ""


class EntryUpdatePayload(BaseModel):
    title: str | None = None
    username: str | None = None
    secret: str | None = None
    url: str | None = None
    base_url: str | None = None
    env_name: str | None = None
    grant_id: str | None = None
    notes: str | None = None
    notes_public: str | None = None
    agent_allowed: bool | None = None
    allowed_commands: str | None = None


class ToggleGrantPayload(BaseModel):
    allowed: bool


class TextAttachmentPayload(BaseModel):
    content: str


class InspectDirPayload(BaseModel):
    path: str = Field(..., min_length=1)


class SwitchDirPayload(BaseModel):
    path: str = Field(..., min_length=1)
    copy_current_vault: bool = False


def _pick_folder_native(initial_dir: str = "", timeout_sec: int = 90) -> str | None:
    """通过独立子进程弹出 Windows 原生文件夹选择框（共享单轮超时，仅主方案启动异常时回退）。"""
    deadline = time.monotonic() + max(5, int(timeout_sec))
    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    tk_script = (
        "import sys, tkinter as tk\n"
        "from tkinter import filedialog\n"
        "root = tk.Tk()\n"
        "root.withdraw()\n"
        "root.attributes('-topmost', True)\n"
        "root.lift()\n"
        "root.focus_force()\n"
        "root.update()\n"
        "init_dir = sys.argv[1] if len(sys.argv) > 1 and sys.argv[1] else None\n"
        "folder = filedialog.askdirectory(parent=root, title='选择 LocalVault 保险箱保存文件夹', initialdir=init_dir)\n"
        "root.destroy()\n"
        "if folder:\n"
        "    print(folder)\n"
    )
    fallback_needed = False
    try:
        proc = subprocess.run(
            [sys.executable, "-X", "utf8", "-c", tk_script, initial_dir or ""],
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=max(1.0, deadline - time.monotonic()),
            creationflags=creation_flags,
        )
        if proc.returncode == 0:
            selected = proc.stdout.strip()
            return selected or None
        fallback_needed = True
    except subprocess.TimeoutExpired:
        return None
    except OSError:
        fallback_needed = True
    except Exception:
        fallback_needed = True

    remaining = deadline - time.monotonic()
    if not fallback_needed or remaining <= 2.0:
        return None

    # 仅在 Tkinter 无法启动时回退 PowerShell 原生 FolderBrowserDialog（共享剩余截止时间）
    ps_script = (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "Add-Type -AssemblyName System.Windows.Forms; "
        "$f = New-Object System.Windows.Forms.Form; "
        "$f.TopMost = $true; $f.StartPosition = 'CenterScreen'; "
        "$d = New-Object System.Windows.Forms.FolderBrowserDialog; "
        "$d.Description = '选择 LocalVault 保险箱保存文件夹'; "
        "$d.UseDescriptionForTitle = $true; "
        "if ($d.ShowDialog($f) -eq 'OK') { [Console]::Out.WriteLine($d.SelectedPath) }; "
        "$f.Dispose()"
    )
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-STA", "-Command", ps_script],
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=max(1.0, remaining),
            creationflags=creation_flags,
        )
        if proc.returncode == 0:
            selected = proc.stdout.strip()
            return selected or None
    except Exception:
        pass
    return None


def _save_file_native(default_filename: str, initial_dir: str = "", timeout_sec: int = 90) -> str | None:
    """通过独立子进程弹出 Windows 原生「另存为」对话框（共享单轮超时，仅主方案启动异常时回退）。"""
    deadline = time.monotonic() + max(5, int(timeout_sec))
    clean_name = Path(default_filename or "export.bin").name
    ext = Path(clean_name).suffix
    if not initial_dir:
        dl_dir = Path.home() / "Downloads"
        desk_dir = Path.home() / "Desktop"
        initial_dir = str(dl_dir if dl_dir.is_dir() else (desk_dir if desk_dir.is_dir() else Path.home()))

    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    tk_script = (
        "import sys, tkinter as tk\n"
        "from tkinter import filedialog\n"
        "root = tk.Tk()\n"
        "root.withdraw()\n"
        "root.attributes('-topmost', True)\n"
        "root.lift()\n"
        "root.focus_force()\n"
        "root.update()\n"
        "init_file = sys.argv[1] if len(sys.argv) > 1 else 'export.bin'\n"
        "init_dir = sys.argv[2] if len(sys.argv) > 2 and sys.argv[2] else None\n"
        "def_ext = sys.argv[3] if len(sys.argv) > 3 else ''\n"
        "path = filedialog.asksaveasfilename(\n"
        "    parent=root,\n"
        "    title='选择导出保存位置 - LocalVault',\n"
        "    initialdir=init_dir,\n"
        "    initialfile=init_file,\n"
        "    defaultextension=def_ext,\n"
        ")\n"
        "root.destroy()\n"
        "if path:\n"
        "    print(path)\n"
    )
    fallback_needed = False
    try:
        proc = subprocess.run(
            [sys.executable, "-X", "utf8", "-c", tk_script, clean_name, initial_dir, ext],
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=max(1.0, deadline - time.monotonic()),
            creationflags=creation_flags,
        )
        if proc.returncode == 0:
            selected = proc.stdout.strip()
            return selected or None
        fallback_needed = True
    except subprocess.TimeoutExpired:
        return None
    except OSError:
        fallback_needed = True
    except Exception:
        fallback_needed = True

    remaining = deadline - time.monotonic()
    if not fallback_needed or remaining <= 2.0:
        return None

    # 仅在 Tkinter 无法启动时回退 PowerShell 原生 SaveFileDialog
    safe_name = clean_name.replace("'", "''")
    safe_dir = initial_dir.replace("'", "''")
    ps_script = (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "Add-Type -AssemblyName System.Windows.Forms; "
        "$f = New-Object System.Windows.Forms.Form; "
        "$f.TopMost = $true; $f.StartPosition = 'CenterScreen'; "
        "$d = New-Object System.Windows.Forms.SaveFileDialog; "
        "$d.Title = '选择导出保存位置 - LocalVault'; "
        f"$d.FileName = '{safe_name}'; "
        f"$d.InitialDirectory = '{safe_dir}'; "
        "$d.Filter = 'All Files (*.*)|*.*'; "
        "if ($d.ShowDialog($f) -eq 'OK') { [Console]::Out.WriteLine($d.FileName) }; "
        "$f.Dispose()"
    )
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-STA", "-Command", ps_script],
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=max(1.0, remaining),
            creationflags=creation_flags,
        )
        if proc.returncode == 0:
            selected = proc.stdout.strip()
            return selected or None
    except Exception:
        pass
    return None


def _is_local_host(host_header: str) -> bool:
    raw = str(host_header or "").strip().lower()
    if not raw:
        return False
    # 剥离端口（兼容 IPv6 [::1]:port）
    if raw.startswith("["):
        host = raw.split("]", 1)[0].lstrip("[")
    else:
        host = raw.split(":", 1)[0]
    return host in ("127.0.0.1", "localhost", "::1", "testserver")


def _is_local_origin(origin_or_referer: str) -> bool:
    raw = str(origin_or_referer or "").strip()
    if not raw:
        return True
    try:
        parsed = urlsplit(raw)
    except ValueError:
        return False
    if parsed.scheme not in ("http", "https"):
        return False
    hostname = (parsed.hostname or "").lower()
    return hostname in ("127.0.0.1", "localhost", "::1", "testserver")


def create_app(
    root: Path | str | None = None,
    session_token: str | None = None,
    boot_code: str | None = None,
) -> FastAPI:
    paths: VaultPaths = build_paths(root)
    cleanup_stale_ephemeral_dirs(paths.ephemeral_dir)
    cfg = load_config(paths)
    auto_lock_min = int(cfg.get("security", {}).get("auto_lock_minutes", 15))
    clipboard_clear_sec = int(cfg.get("security", {}).get("clipboard_clear_seconds", 15))

    grant_store = GrantStore(paths)
    vault = KdbxVaultManager(paths, grant_store, auto_lock_minutes=auto_lock_min)
    bridge = AgentBridge(paths)
    token = session_token or os.environ.get("LOCAL_VAULT_SESSION_TOKEN") or secrets.token_urlsafe(24)

    # 一次性短时启动码池：code -> expire_monotonic
    boot_lock = threading.Lock()
    boot_codes: dict[str, float] = {}
    initial_boot = boot_code or os.environ.get("LOCAL_VAULT_BOOT_CODE") or ""
    if initial_boot:
        boot_codes[initial_boot] = time.monotonic() + 60.0

    def _issue_boot_code(ttl_sec: float = 60.0) -> str:
        code = secrets.token_urlsafe(24)
        now = time.monotonic()
        with boot_lock:
            expired = [k for k, exp in boot_codes.items() if exp <= now]
            for k in expired:
                boot_codes.pop(k, None)
            boot_codes[code] = now + ttl_sec
        return code

    def _consume_boot_code(code: str) -> bool:
        if not code:
            return False
        now = time.monotonic()
        with boot_lock:
            exp = boot_codes.pop(code, None)
            return exp is not None and exp > now

    app = FastAPI(title="LocalVault", version=__version__, docs_url=None, redoc_url=None)
    app.state.paths = paths
    app.state.vault = vault
    app.state.grant_store = grant_store
    app.state.session_token = token

    @app.middleware("http")
    async def local_security_middleware(request: Request, call_next):
        host_hdr = request.headers.get("host", "")
        if host_hdr and not _is_local_host(host_hdr):
            return JSONResponse(status_code=403, content={"detail": "仅允许从本地回环地址访问 LocalVault。"})

        if request.method.upper() not in ("GET", "HEAD", "OPTIONS"):
            origin = request.headers.get("origin", "")
            referer = request.headers.get("referer", "")
            if (origin and not _is_local_origin(origin)) or (referer and not _is_local_origin(referer)):
                return JSONResponse(status_code=403, content={"detail": "拒绝跨站写请求（Origin/Referer 校验未通过）。"})

        response = await call_next(request)
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store, max-age=0"
            response.headers["Pragma"] = "no-cache"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    def verify_token(
        x_vault_token: str | None = Header(default=None),
        lv_session: str | None = Cookie(default=None),
    ) -> None:
        supplied = x_vault_token or lv_session or ""
        if not supplied or not secrets.compare_digest(supplied, token):
            raise HTTPException(status_code=401, detail="本地会话令牌无效或缺失，请从桌面快捷方式重新打开面板。")

    def _handle_vault_exc(exc: Exception) -> HTTPException:
        if isinstance(exc, VaultNotInitializedError):
            return HTTPException(status_code=409, detail=str(exc))
        if isinstance(exc, VaultLockedError):
            return HTTPException(status_code=423, detail=str(exc))
        if isinstance(exc, VaultAuthError):
            return HTTPException(status_code=401, detail=str(exc))
        if isinstance(exc, (VaultError, GrantConflictError)):
            return HTTPException(status_code=400, detail=str(exc))
        return HTTPException(status_code=500, detail=str(exc))

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {"ok": True, "version": __version__}

    @app.post("/api/session/boot-code", dependencies=[Depends(verify_token)])
    def create_boot_code() -> dict[str, Any]:
        return {"boot_code": _issue_boot_code(60.0), "expires_in": 60}

    @app.get("/", response_class=HTMLResponse)
    def index_page(boot: str | None = None) -> Response:
        if boot:
            if not _consume_boot_code(boot):
                raise HTTPException(status_code=401, detail="一次性启动码已失效或已使用，请重新打开桌面窗口。")
            resp = RedirectResponse(url="/", status_code=302)
            resp.set_cookie(
                key="lv_session",
                value=token,
                httponly=True,
                samesite="strict",
                path="/",
            )
            resp.headers["Cache-Control"] = "no-store, max-age=0"
            return resp
        return FileResponse(paths.web_dir / "index.html")

    app.mount("/static", StaticFiles(directory=str(paths.web_dir)), name="static")

    @app.get("/api/status", dependencies=[Depends(verify_token)])
    def get_status() -> dict[str, Any]:
        st = vault.status()
        st["clipboard_clear_seconds"] = clipboard_clear_sec
        st["version"] = __version__
        return st

    @app.post("/api/vault/init", dependencies=[Depends(verify_token)])
    def init_vault(body: PasswordPayload) -> dict[str, Any]:
        try:
            return vault.init_vault(body.master_password)
        except Exception as exc:
            raise _handle_vault_exc(exc) from exc

    @app.post("/api/vault/unlock", dependencies=[Depends(verify_token)])
    def unlock_vault(body: PasswordPayload) -> dict[str, Any]:
        try:
            return vault.unlock(body.master_password)
        except Exception as exc:
            raise _handle_vault_exc(exc) from exc

    @app.post("/api/vault/lock", dependencies=[Depends(verify_token)])
    def lock_vault() -> dict[str, Any]:
        return vault.lock()

    @app.post("/api/vault/pick-folder", dependencies=[Depends(verify_token)])
    def pick_vault_folder() -> dict[str, Any]:
        init_dir = str(vault.paths.vault_dir) if vault.paths.vault_dir.exists() else ""
        selected = _pick_folder_native(init_dir)
        if not selected:
            return {"cancelled": True, "path": "", "info": None}
        try:
            info = vault.inspect_vault_dir(selected)
            return {"cancelled": False, "path": info["vault_dir"], "info": info}
        except Exception as exc:
            raise _handle_vault_exc(exc) from exc

    @app.post("/api/vault/inspect-dir", dependencies=[Depends(verify_token)])
    def inspect_vault_dir(body: InspectDirPayload) -> dict[str, Any]:
        try:
            return vault.inspect_vault_dir(body.path)
        except Exception as exc:
            raise _handle_vault_exc(exc) from exc

    @app.post("/api/vault/switch-dir", dependencies=[Depends(verify_token)])
    def switch_vault_dir(body: SwitchDirPayload) -> dict[str, Any]:
        try:
            st = vault.switch_vault_dir(body.path, copy_current_vault=body.copy_current_vault)
            app.state.paths = vault.paths
            st["clipboard_clear_seconds"] = clipboard_clear_sec
            st["version"] = __version__
            return st
        except Exception as exc:
            raise _handle_vault_exc(exc) from exc

    @app.get("/api/vault/backup", dependencies=[Depends(verify_token)])
    def download_backup() -> Response:
        try:
            fname, raw = vault.export_backup_bytes()
            return Response(
                content=raw,
                media_type="application/octet-stream",
                headers={"Content-Disposition": f'attachment; filename="{fname}"'},
            )
        except Exception as exc:
            raise _handle_vault_exc(exc) from exc

    @app.get("/api/entries", dependencies=[Depends(verify_token)])
    def list_entries(kind: str | None = None, q: str | None = None) -> dict[str, Any]:
        try:
            items = vault.list_entries(kind=kind, query=q)
            return {"count": len(items), "entries": items}
        except Exception as exc:
            raise _handle_vault_exc(exc) from exc

    @app.get("/api/entries/{entry_uuid}", dependencies=[Depends(verify_token)])
    def get_entry(entry_uuid: str) -> dict[str, Any]:
        try:
            return vault.get_entry(entry_uuid, include_secret=True)
        except Exception as exc:
            raise _handle_vault_exc(exc) from exc

    @app.post("/api/entries", dependencies=[Depends(verify_token)])
    def create_entry(body: EntryCreatePayload) -> dict[str, Any]:
        try:
            return vault.create_entry(**body.model_dump())
        except Exception as exc:
            raise _handle_vault_exc(exc) from exc

    @app.put("/api/entries/{entry_uuid}", dependencies=[Depends(verify_token)])
    def update_entry(entry_uuid: str, body: EntryUpdatePayload) -> dict[str, Any]:
        try:
            return vault.update_entry(entry_uuid, **body.model_dump())
        except Exception as exc:
            raise _handle_vault_exc(exc) from exc

    @app.post("/api/entries/{entry_uuid}/grant", dependencies=[Depends(verify_token)])
    def toggle_grant(entry_uuid: str, body: ToggleGrantPayload) -> dict[str, Any]:
        try:
            return vault.toggle_agent_grant(entry_uuid, body.allowed)
        except Exception as exc:
            raise _handle_vault_exc(exc) from exc

    @app.delete("/api/entries/{entry_uuid}", dependencies=[Depends(verify_token)])
    def delete_entry(entry_uuid: str) -> dict[str, Any]:
        try:
            vault.delete_entry(entry_uuid)
            return {"ok": True}
        except Exception as exc:
            raise _handle_vault_exc(exc) from exc

    @app.post("/api/entries/{entry_uuid}/attachments", dependencies=[Depends(verify_token)])
    async def upload_attachment(entry_uuid: str, file: UploadFile = File(...)) -> dict[str, Any]:
        try:
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = await file.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_ATTACHMENT_BYTES:
                    raise HTTPException(
                        status_code=413,
                        detail=f"单个附件大小不能超过 {MAX_ATTACHMENT_BYTES // (1024 * 1024)} MB。",
                    )
                chunks.append(chunk)
            data = b"".join(chunks)
            return vault.upload_attachment(entry_uuid, file.filename or "config.conf", data)
        except HTTPException:
            raise
        except Exception as exc:
            raise _handle_vault_exc(exc) from exc

    @app.get("/api/entries/{entry_uuid}/attachments/{filename}", dependencies=[Depends(verify_token)])
    def download_attachment(entry_uuid: str, filename: str) -> Response:
        try:
            fname, data = vault.read_attachment(entry_uuid, filename)
            return Response(
                content=data,
                media_type="application/octet-stream",
                headers={"Content-Disposition": f'attachment; filename="{fname}"'},
            )
        except Exception as exc:
            raise _handle_vault_exc(exc) from exc

    @app.get("/api/entries/{entry_uuid}/attachments/{filename}/text", dependencies=[Depends(verify_token)])
    def read_attachment_text(entry_uuid: str, filename: str) -> dict[str, Any]:
        try:
            fname, data = vault.read_attachment(entry_uuid, filename)
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError:
                text = data.decode("utf-8", errors="replace")
            return {"filename": fname, "content": text, "size_bytes": len(data)}
        except Exception as exc:
            raise _handle_vault_exc(exc) from exc

    @app.put("/api/entries/{entry_uuid}/attachments/{filename}/text", dependencies=[Depends(verify_token)])
    def save_attachment_text(entry_uuid: str, filename: str, body: TextAttachmentPayload) -> dict[str, Any]:
        try:
            return vault.update_text_attachment(entry_uuid, filename, body.content)
        except Exception as exc:
            raise _handle_vault_exc(exc) from exc

    @app.delete("/api/entries/{entry_uuid}/attachments/{filename}", dependencies=[Depends(verify_token)])
    def remove_attachment(entry_uuid: str, filename: str) -> dict[str, Any]:
        try:
            return vault.delete_attachment(entry_uuid, filename)
        except Exception as exc:
            raise _handle_vault_exc(exc) from exc

    @app.get("/api/entries/{entry_uuid}/history", dependencies=[Depends(verify_token)])
    def entry_history(entry_uuid: str) -> dict[str, Any]:
        try:
            return {"history": vault.get_entry_history(entry_uuid)}
        except Exception as exc:
            raise _handle_vault_exc(exc) from exc

    @app.get("/api/grants", dependencies=[Depends(verify_token)])
    def list_grants() -> dict[str, Any]:
        items = grant_store.list_grants()
        return {"count": len(items), "grants": items}

    @app.get("/api/adapters", dependencies=[Depends(verify_token)])
    def get_adapters() -> dict[str, Any]:
        return bridge.generate_configs(write_files=True)

    @app.post("/api/shutdown", dependencies=[Depends(verify_token)])
    def shutdown_server() -> dict[str, Any]:
        vault.lock()

        def _exit_soon() -> None:
            time.sleep(0.25)
            os.kill(os.getpid(), signal.SIGTERM)

        threading.Thread(target=_exit_soon, daemon=True).start()
        return {"ok": True, "message": "本地保险箱服务正在安全关闭。"}

    return app
