"""LocalVault 命令行入口（secret-run）：授权清单查看、安全注入运行、适配器生成与推送自检。"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .config import build_paths
from .grants import GrantStore
from .runner import run_with_secrets


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="secret-run", description="LocalVault 安全密钥注入与管理工具")
    parser.add_argument("--root", type=str, default=None, help="LocalVault 根目录路径")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_list = sub.add_parser("list", help="列出所有已授权给 Agent 的条目（零明文）")
    p_list.add_argument("--kind", choices=["api_key", "network_config", "password"], default=None)
    p_list.add_argument("--json", action="store_true", dest="as_json", help="以 JSON 格式输出")

    p_check = sub.add_parser("check", help="检查指定 grant_id 状态")
    p_check.add_argument("grant_id", type=str)

    p_run = sub.add_parser("run", help="以 shell=False 方式注入密钥/临时配置文件并运行命令")
    p_run.add_argument("--secret", action="append", default=[], help="注入的环境变量类 grant_id（支持 id:ENV_NAME）")
    p_run.add_argument("--file", action="append", default=[], help="注入的网络配置文件 grant_id（用完即焚）")
    p_run.add_argument("--cwd", type=str, default=None, help="子进程工作目录")
    p_run.add_argument("--timeout", type=int, default=120, help="超时时间（秒）")
    p_run.add_argument("command", nargs=argparse.REMAINDER, help="要执行的命令，建议前置 '--'")

    sub.add_parser("adapters", help="重新生成 adapters/generated/ 下所有跨 Agent 适配配置")

    args = parser.parse_args(argv)
    paths = build_paths(args.root)
    grant_store = GrantStore(paths)

    if args.cmd == "list":
        items = grant_store.list_grants(kind=args.kind)
        if args.as_json:
            print(json.dumps({"count": len(items), "grants": items}, ensure_ascii=False, indent=2))
            return 0
        if not items:
            print("当前没有已授权给 Agent 的条目。请在本地面板中勾选『允许 Agent 调用』。")
            return 0
        for item in items:
            extra = item.get("filename") if item.get("payload_type") == "file" else item.get("env_name")
            print(f"- {item['grant_id']} [{item['kind']}] -> {extra} | {item['title']}")
        return 0

    if args.cmd == "check":
        meta = grant_store.get_grant_meta(args.grant_id)
        print(json.dumps(meta, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "run":
        cmd_parts = list(args.command or [])
        if cmd_parts and cmd_parts[0] == "--":
            cmd_parts = cmd_parts[1:]
        if not cmd_parts:
            print("错误：请提供要执行的命令，例如：secret-run run --secret openai_main -- python test.py", file=sys.stderr)
            return 2
        res = run_with_secrets(
            paths,
            grant_store,
            command=cmd_parts[0],
            args=cmd_parts[1:],
            secret_ids=args.secret,
            file_ids=args.file,
            cwd=args.cwd,
            timeout_sec=args.timeout,
        )
        if res["stdout"]:
            sys.stdout.write(res["stdout"])
        if res["stderr"]:
            sys.stderr.write(res["stderr"])
        return int(res["exit_code"])

    if args.cmd == "adapters":
        from .bridge import AgentBridge

        bridge = AgentBridge(paths)
        out = bridge.generate_configs(write_files=True)
        print(f"已生成跨 Agent 适配配置至: {paths.adapters_generated_dir}")
        for key in sorted(out["written_files"]):
            print(f"  - {key}")
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
