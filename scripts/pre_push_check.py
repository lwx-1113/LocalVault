"""GitHub 推送前安全红线自检脚本：严防加密主库、DPAPI 授权载荷、本机个人路径或真实密钥被提交。"""

from __future__ import annotations

import getpass
import re
import subprocess
import sys
from pathlib import Path

FORBIDDEN_PREFIXES = (
    "vault/",
    "runtime/",
    "adapters/generated/",
    ".venv/",
)

FORBIDDEN_SUFFIXES = (
    ".kdbx",
    ".keyx",
    ".dpapi",
    ".bak",
    ".pid",
    ".log",
)

FORBIDDEN_EXACT = {
    "config.local.json",
    "handoff.md",
}

def _build_secret_patterns() -> list[tuple[str, re.Pattern[str]]]:
    patterns: list[tuple[str, re.Pattern[str]]] = [
        ("OpenAI Key 特征", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
        ("GitHub Token 特征", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
        ("Google API Key 特征", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
        ("私钥 PEM 块", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ]
    user = (getpass.getuser() or Path.home().name or "").strip()
    if len(user) >= 2:
        escaped_user = re.escape(user)
        patterns.append(("本机个人用户路径", re.compile(rf"C:\\\\?Users\\\\?{escaped_user}\b", re.IGNORECASE)))
    return patterns


SECRET_PATTERNS = _build_secret_patterns()


def _git_tracked_and_staged(root: Path) -> list[str]:
    files: set[str] = set()
    for args in (["git", "ls-files"], ["git", "diff", "--cached", "--name-only"]):
        proc = subprocess.run(args, cwd=str(root), shell=False, capture_output=True, text=True)
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                line = line.strip().replace("\\", "/")
                if line:
                    files.add(line)
    return sorted(files)


def scan_repository(root: Path) -> list[str]:
    """扫描仓库中被 Git 追踪或暂存的文件，返回所有违规项列表（为空表示安全通过）。"""
    violations: list[str] = []
    files = _git_tracked_and_staged(root)

    # 若尚未初始化 git，回退扫描工作树（跳过 .gitignore 中的已知隔离目录）
    if not (root / ".git").exists():
        for p in root.rglob("*"):
            if not p.is_file():
                continue
            rel = p.relative_to(root).as_posix()
            if any(rel.startswith(pref) for pref in (".git/", ".venv/", "vault/", "runtime/", "adapters/generated/")):
                continue
            if "/__pycache__/" in f"/{rel}/":
                continue
            files.append(rel)
        files = sorted(set(files))

    for rel in files:
        lower = rel.lower()
        if any(lower.startswith(pref) for pref in FORBIDDEN_PREFIXES):
            violations.append(f"[禁止追踪目录] {rel}")
            continue
        if any(lower.endswith(suf) for suf in FORBIDDEN_SUFFIXES):
            violations.append(f"[禁止追踪敏感后缀] {rel}")
            continue
        if Path(rel).name.lower() in FORBIDDEN_EXACT:
            violations.append(f"[禁止追踪本机配置] {rel}")
            continue

        full = root / rel
        if not full.exists() or not full.is_file():
            continue
        # 跳过自身规则定义文件与单元测试中的模拟假数据文件
        if rel in ("scripts/pre_push_check.py",) or rel.startswith("tests/"):
            continue
        try:
            text = full.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for label, regex in SECRET_PATTERNS:
            if regex.search(text):
                violations.append(f"[疑似敏感内容:{label}] {rel}")

    return violations


def main() -> int:
    root = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent
    violations = scan_repository(root)
    if violations:
        print("PRE_PUSH_CHECK_FAILED: 检测到敏感文件或内容，严禁推送至 GitHub！", file=sys.stderr)
        for v in violations:
            print(f"  - {v}", file=sys.stderr)
        return 1
    print(f"PRE_PUSH_CHECK_OK: {root} 零敏感文件、零个人路径、零密钥特征，可安全推送。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
