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


def _read_message(stdin_buf) -> tuple[dict | None, str]:
    while True:
        raw_line = stdin_buf.readline()
        if not raw_line:
            return None, "eof"
        stripped = raw_line.strip()
        if not stripped:
            continue

        if stripped.lower().startswith(b"content-length:"):
            try:
                length = int(stripped.split(b":", 1)[1].strip())
            except ValueError:
                continue
            while True:
                hdr = stdin_buf.readline()
                if not hdr or hdr.strip() == b"":
                    break
            body = stdin_buf.read(length)
            if not body:
                return None, "eof"
            return json.loads(body.decode("utf-8")), "header"

        return json.loads(stripped.decode("utf-8")), "line"


def _write_message(stdout_buf, payload: dict, framing: str, lock: threading.Lock) -> None:
    encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    with lock:
        if framing == "header":
            header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
            stdout_buf.write(header + encoded)
        else:
            stdout_buf.write(encoded + b"\n")
        stdout_buf.flush()


def serve_stdio(root: Path | None = None) -> int:
    # 锁定协议专用二进制通道，并将 Python sys.stdout 重定向至 stderr，
    # 彻底防止任何子模块意外 print() 污染 JSON-RPC 帧流导致插件断连。
    stdin_buf = sys.stdin.buffer
    stdout_buf = sys.stdout.buffer
    sys.stdout = sys.stderr

    paths = build_paths(root)
    handler = VaultMCPHandler(paths)
    write_lock = threading.Lock()

    def _dispatch(msg_obj: dict, frame_mode: str) -> None:
        try:
            resp = handler.handle_request(msg_obj)
        except Exception as exc:
            req_id = msg_obj.get("id")
            if req_id is None:
                return
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32000, "message": f"Internal error: {exc}"},
            }
        if resp is not None:
            _write_message(stdout_buf, resp, frame_mode, write_lock)

    with ThreadPoolExecutor(max_workers=8, thread_name_prefix="lv-mcp") as pool:
        while True:
            try:
                msg, framing = _read_message(stdin_buf)
            except json.JSONDecodeError as exc:
                err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}}
                _write_message(stdout_buf, err, "line", write_lock)
                continue

            if framing == "eof" or msg is None:
                break

            method = msg.get("method")
            # initialize 同步完成，其余请求并发派发，避免文件夹选框等长耗时操作阻塞心跳与其他按钮
            if method == "initialize":
                _dispatch(msg, framing)
            else:
                pool.submit(_dispatch, msg, framing)
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description="LocalVault MCP stdio server")
    parser.add_argument("--root", type=str, default=None, help="LocalVault 根目录路径")
    args = parser.parse_args()
    raise SystemExit(serve_stdio(Path(args.root) if args.root else None))


if __name__ == "__main__":
    main()
