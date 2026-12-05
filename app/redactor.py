"""子进程输出脱敏引擎：严防被注入的密钥或配置文件敏感内容回显至 Agent 对话上下文。"""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
from urllib.parse import quote


@dataclass
class OutputRedactor:
    """注册需要屏蔽的敏感值，并对任意文本执行全量脱敏替换。"""

    _patterns: list[tuple[str, str]] = field(default_factory=list)
    _seen: set[str] = field(default_factory=set)

    def add_secret(self, label: str, value: str | bytes | None) -> None:
        if not value:
            return
        if isinstance(value, bytes):
            try:
                text = value.decode("utf-8", errors="ignore")
            except Exception:
                text = ""
            b64 = base64.b64encode(value).decode("ascii")
            b64url = base64.urlsafe_b64encode(value).decode("ascii")
            self._register(label, b64, min_len=6)
            self._register(label, b64url, min_len=6)
        else:
            text = str(value)
            raw_bytes = text.encode("utf-8")
            b64 = base64.b64encode(raw_bytes).decode("ascii")
            b64url = base64.urlsafe_b64encode(raw_bytes).decode("ascii")
            self._register(label, b64, min_len=6)
            self._register(label, b64url, min_len=6)

        if not text:
            return
        self._register(label, text, min_len=4)
        url_quoted = quote(text, safe="")
        if url_quoted != text:
            self._register(label, url_quoted, min_len=6)
        stripped = text.strip()
        if stripped != text:
            self._register(label, stripped, min_len=4)
            stripped_quoted = quote(stripped, safe="")
            if stripped_quoted != stripped:
                self._register(label, stripped_quoted, min_len=6)

        # 若为多行配置/私钥，额外注册较长的非注释行，防止部分行泄露
        lines = text.splitlines()
        if len(lines) > 1:
            for line in lines:
                cand = line.strip()
                if len(cand) >= 12 and not cand.startswith("#"):
                    self._register(label, cand, min_len=12)

    def _register(self, label: str, token: str, min_len: int) -> None:
        if len(token) < min_len or token in self._seen:
            return
        self._seen.add(token)
        self._patterns.append((token, f"[REDACTED:{label}]"))

    def redact(self, text: str) -> str:
        if not text or not self._patterns:
            return text
        # 按长度降序替换，确保长密钥优先匹配
        result = text
        for token, replacement in sorted(self._patterns, key=lambda item: len(item[0]), reverse=True):
            if token in result:
                result = result.replace(token, replacement)
        return result
