"""LocalVault 独立桌面窗口启动器与单实例管理器（基于 Edge/Chrome --app 模式，零常驻冗余）。"""

from __future__ import annotations

import argparse
import base64
import json
import os
import secrets
import socket
import subprocess
import sys
import time
import urllib.request
import webbrowser
from pathlib import Path

from .config import VaultPaths, atomic_write_text, build_paths, ensure_dirs, load_config
from .dpapi import dpapi_decrypt, dpapi_encrypt


def _session_file(paths: VaultPaths) -> Path:
    return paths.runtime_dir / "session.json"


def _encode_session_token(token: str) -> dict[str, str]:
    if sys.platform == "win32":
        try:
            cipher = dpapi_encrypt(token.encode("utf-8"))
            return {"token_dpapi_b64": base64.b64encode(cipher).decode("ascii")}
        except Exception:
            pass
    return {"token": token}


def _decode_session_token(sess: dict) -> str:
    b64 = str(sess.get("token_dpapi_b64") or "").strip()
    if b64 and sys.platform == "win32":
        try:
            return dpapi_decrypt(base64.b64decode(b64)).decode("utf-8")
        except Exception:
            return ""
    return str(sess.get("token") or "")


def _request_boot_code(host: str, port: int, token: str) -> str:
    req = urllib.request.Request(
        f"http://{host}:{port}/api/session/boot-code",
        method="POST",
        headers={"X-Vault-Token": token},
    )
    with urllib.request.urlopen(req, timeout=2.0) as resp:
        payload = json.loads(resp.read().decode("utf-8"))
        return str(payload.get("boot_code") or "")


def _find_app_browser() -> str | None:
    candidates = [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    ]
    for path in candidates:
        if Path(path).exists():
            return path
    return None


def _is_healthy(host: str, port: int) -> bool:
    try:
        with urllib.request.urlopen(f"http://{host}:{port}/api/health", timeout=1.2) as resp:
            return resp.status == 200
    except Exception:
        return False


def _pick_free_port(host: str, preferred: int) -> int:
    for port in [preferred, *range(preferred + 1, preferred + 30)]:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind((host, port))
                return port
            except OSError:
                continue
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((host, 0))
        return int(s.getsockname()[1])


def _open_window(url: str, paths: VaultPaths) -> None:
    browser = _find_app_browser()
    if browser:
        profile_dir = paths.runtime_dir / "app_profile"
        profile_dir.mkdir(parents=True, exist_ok=True)
        creation_flags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        subprocess.Popen(
            [
                browser,
                f"--app={url}",
                f"--user-data-dir={profile_dir}",
                "--window-size=1260,840",
                "--disable-features=TranslateUI",
            ],
            shell=False,
            creationflags=creation_flags,
        )
    else:
        webbrowser.open(url)


def launch(root: Path | None = None, no_browser: bool = False, *, quiet: bool = False) -> int:
    paths = build_paths(root)
    ensure_dirs(paths)
    cfg = load_config(paths)
    host = cfg["server"]["host"]
    preferred_port = int(cfg["server"]["port"])
    sess_file = _session_file(paths)

    # 1. 若已有活跃实例，申请一次性短时启动码并弹出窗口（避免长期令牌进入 URL/浏览器历史）
    if sess_file.exists():
        try:
            sess = json.loads(sess_file.read_text(encoding="utf-8"))
            sess_token = _decode_session_token(sess)
            if sess_token and _is_healthy(sess["host"], int(sess["port"])):
                boot_code = _request_boot_code(sess["host"], int(sess["port"]), sess_token)
                url = f"http://{sess['host']}:{sess['port']}/?boot={boot_code}"
                if not no_browser:
                    _open_window(url, paths)
                if not quiet:
                    print(f"LocalVault 已运行: http://{sess['host']}:{sess['port']}/")
                return 0
        except Exception:
            pass

    # 2. 启动全新本地服务进程（绑定 127.0.0.1 + 随机 Token + 一次性启动码）
    port = _pick_free_port(host, preferred_port)
    token = secrets.token_urlsafe(24)
    boot_code = secrets.token_urlsafe(24)

    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONPATH"] = str(paths.root)
    env["LOCAL_VAULT_ROOT"] = str(paths.root)
    env["LOCAL_VAULT_SESSION_TOKEN"] = token
    env["LOCAL_VAULT_BOOT_CODE"] = boot_code

    py_exe = str(paths.root / ".venv" / "Scripts" / "python.exe")
    if not Path(py_exe).exists():
        py_exe = sys.executable

    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    log_path = paths.runtime_dir / "server.log"
    with open(log_path, "ab") as log_f:
        proc = subprocess.Popen(
            [py_exe, "-X", "utf8", "-m", "app.launcher", "--serve-worker", "--root", str(paths.root), "--host", host, "--port", str(port)],
            cwd=str(paths.root),
            env=env,
            shell=False,
            stdout=log_f,
            stderr=log_f,
            creationflags=creation_flags,
        )

    sess_payload = {"pid": proc.pid, "host": host, "port": port, **_encode_session_token(token)}
    atomic_write_text(
        sess_file,
        json.dumps(sess_payload, ensure_ascii=False, indent=2),
    )
    atomic_write_text(paths.server_pid_file, str(proc.pid))

    # 等待服务就绪
    deadline = time.monotonic() + 12.0
    ready = False
    while time.monotonic() < deadline:
        if _is_healthy(host, port):
            ready = True
            break
        if proc.poll() is not None:
            break
        time.sleep(0.2)

    if not ready:
        if not quiet:
            print(f"启动本地保险箱服务失败，请查看日志: {log_path}", file=sys.stderr)
        return 1

    url = f"http://{host}:{port}/?boot={boot_code}"
    if not no_browser:
        _open_window(url, paths)
    if not quiet:
        print(f"LocalVault 已启动: http://{host}:{port}/")
    return 0


def stop_server(root: Path | None = None) -> int:
    paths = build_paths(root)
    sess_file = _session_file(paths)
    stopped = False

    if sess_file.exists():
        try:
            sess = json.loads(sess_file.read_text(encoding="utf-8"))
            sess_token = _decode_session_token(sess)
            req = urllib.request.Request(
                f"http://{sess['host']}:{sess['port']}/api/shutdown",
                method="POST",
                headers={"X-Vault-Token": sess_token},
            )
            with urllib.request.urlopen(req, timeout=2.0):
                stopped = True
        except Exception:
            pass
        try:
            sess_file.unlink(missing_ok=True)
        except OSError:
            pass

    if not stopped and paths.server_pid_file.exists():
        try:
            pid = int(paths.server_pid_file.read_text(encoding="utf-8").strip())
            subprocess.run(["taskkill", "/PID", str(pid), "/F"], shell=False, capture_output=True)
            stopped = True
        except Exception:
            pass

    try:
        paths.server_pid_file.unlink(missing_ok=True)
    except OSError:
        pass

    print("LocalVault 本地服务已停止。" if stopped else "未检测到正在运行的 LocalVault 服务。")
    return 0


def _serve_worker(root: Path | None, host: str, port: int) -> int:
    import uvicorn

    from .server import create_app

    app = create_app(root=root)
    uvicorn.run(app, host=host, port=port, log_level="warning")
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description="LocalVault 桌面独立窗口启动器")
    parser.add_argument("--root", type=str, default=None)
    parser.add_argument("--stop", action="store_true", help="停止本地保险箱服务")
    parser.add_argument("--no-browser", action="store_true", help="仅启动服务不拉起窗口")
    parser.add_argument("--serve-worker", action="store_true", help="内部参数：直接运行 uvicorn 服务")
    parser.add_argument("--host", type=str, default="127.0.0.1")
    parser.add_argument("--port", type=int, default=18923)
    args = parser.parse_args()

    root = Path(args.root) if args.root else None
    if args.serve_worker:
        raise SystemExit(_serve_worker(root, args.host, args.port))
    if args.stop:
        raise SystemExit(stop_server(root))
    raise SystemExit(launch(root, no_browser=args.no_browser))


if __name__ == "__main__":
    main()
