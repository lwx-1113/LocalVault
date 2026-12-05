"""LocalVault MCP stdio 服务入口（显式 UTF-8 字节流读写，并发请求调度 + 防 stdout 污染保护）。"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import sys
import threading
from pathlib import Path

from .config import build_paths
from .mcp_core import VaultMCPHandler

MAX_FRAME_BYTES = 40 * 1024 * 1024  # 40 MB 上限（兼容 25 MB 附件的 Base64 传输）
MAX_PENDING_REQUESTS = 24
FAST_PATH_METHODS = frozenset({"initialize", "ping"})
FAST_PATH_TOOLS = frozenset({"app_vault_status", "app_vault_lock"})


class FrameError(ValueError):
    """MCP 协议帧大小、编码或格式异常。"""


def _read_message(stdin_buf) -> tuple[dict | None, str]:
    while True:
        raw_line = stdin_buf.readline(MAX_FRAME_BYTES + 1)
        if not raw_line:
            return None, "eof"
        if len(raw_line) > MAX_FRAME_BYTES:
            # 丢弃当前超长行的剩余字节，避免后续帧错位
            while raw_line and not raw_line.endswith(b"\n"):
                raw_line = stdin_buf.readline(65536)
            raise FrameError(f"输入行超过最大限制 ({MAX_FRAME_BYTES} bytes)")

        stripped = raw_line.strip()
        if not stripped:
            continue

        if stripped.lower().startswith(b"content-length:"):
            try:
                length = int(stripped.split(b":", 1)[1].strip())
            except ValueError as exc:
                raise FrameError("无效的 Content-Length 头") from exc
            if length < 0 or length > MAX_FRAME_BYTES:
                raise FrameError(f"Content-Length 越界: {length}")
            while True:
                hdr = stdin_buf.readline(65536)
                if not hdr or hdr.strip() == b"":
                    break
            body = stdin_buf.read(length)
            if not body:
                return None, "eof"
            try:
                parsed = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise FrameError(f"无法解析 JSON-RPC 请求体: {exc}") from exc
            if not isinstance(parsed, dict):
                raise FrameError("JSON-RPC 消息必须是对象")
            return parsed, "header"

        try:
            parsed = json.loads(stripped.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise FrameError(f"无法解析 JSON-RPC 行消息: {exc}") from exc
        if not isinstance(parsed, dict):
            raise FrameError("JSON-RPC 消息必须是对象")
        return parsed, "line"


def _write_message(stdout_buf, payload: dict, framing: str, lock: threading.Lock) -> None:
    encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    with lock:
        if framing == "header":
            header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
            stdout_buf.write(header + encoded)
        else:
            stdout_buf.write(encoded + b"\n")
        stdout_buf.flush()


def _is_fast_path(msg: dict) -> bool:
    method = msg.get("method")
    if method in FAST_PATH_METHODS:
        return True
    if method == "tools/call":
        params = msg.get("params")
        if isinstance(params, dict) and params.get("name") in FAST_PATH_TOOLS:
            return True
    return False


def serve_stdio(root: Path | None = None, *, agent_only: bool | None = None) -> int:
    # 锁定协议专用二进制通道，并将 Python sys.stdout 重定向至 stderr，
    # 彻底防止任何子模块意外 print() 污染 JSON-RPC 帧流导致插件断连。
    stdin_buf = sys.stdin.buffer
    stdout_buf = sys.stdout.buffer
    sys.stdout = sys.stderr

    paths = build_paths(root)
    handler = VaultMCPHandler(paths, agent_only=agent_only)
    write_lock = threading.Lock()
    inflight_sem = threading.BoundedSemaphore(MAX_PENDING_REQUESTS)

    def _dispatch(msg_obj: dict, frame_mode: str, release_sem: bool = False) -> None:
        try:
            resp = handler.handle_request(msg_obj)
        except Exception as exc:
            req_id = msg_obj.get("id")
            if req_id is None:
                resp = None
            else:
                resp = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32000, "message": f"Internal error: {exc}"},
                }
        finally:
            if release_sem:
                inflight_sem.release()
        if resp is not None:
            _write_message(stdout_buf, resp, frame_mode, write_lock)

    with ThreadPoolExecutor(max_workers=8, thread_name_prefix="lv-mcp") as pool:
        while True:
            try:
                msg, framing = _read_message(stdin_buf)
            except FrameError as exc:
                err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}}
                _write_message(stdout_buf, err, "line", write_lock)
                continue

            if framing == "eof" or msg is None:
                break

            if _is_fast_path(msg):
                _dispatch(msg, framing, release_sem=False)
                continue

            if not inflight_sem.acquire(blocking=False):
                req_id = msg.get("id")
                if req_id is not None:
                    busy = {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32001, "message": "LocalVault 服务繁忙，请稍后重试。"},
                    }
                    _write_message(stdout_buf, busy, framing, write_lock)
                continue

            pool.submit(_dispatch, msg, framing, True)
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description="LocalVault MCP stdio server")
    parser.add_argument("--root", type=str, default=None, help="LocalVault 根目录路径")
    parser.add_argument(
        "--agent-only",
        action="store_true",
        help="仅暴露只读与零明文注入工具，彻底禁用管理面板工具（推荐外部 Agent 客户端使用）",
    )
    args = parser.parse_args()
    agent_only = True if args.agent_only else None
    raise SystemExit(serve_stdio(Path(args.root) if args.root else None, agent_only=agent_only))


if __name__ == "__main__":
    main()
