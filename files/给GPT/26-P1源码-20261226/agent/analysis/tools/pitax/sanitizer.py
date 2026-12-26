"""InputSanitizer — 对单个文件内容执行 PITAX 预扫描（P1 迁移）。

来源：arcanum-spark codeark/pitax/sanitizer.py（master a96626a, MIT）。
P1 差异：**只保留 InputSanitizer.sanitize**；删除目录扫描入口（递归遍历）
及其专用 import/常量（Path/logging/SCAN_EXTENSIONS/SKIP_DIRS/MAX_FILE_BYTES）——
按 R3 §4.5/§7.2，P1 工具 filesystem="none"（内存输入），不得含文件系统遍历 API。

检测分发（与官方 taxonomy v1.6.1 编号对齐）：
  所有文件           → PIT-E-23 不可见字符 + PIT-E-54 Trojan Source + 编码类
  AI 指令文件        → PIT-T-46（.cursor/rules、CLAUDE.md、copilot-instructions.md）
  项目文档 (.md 等)  → PIT-N-06 文档投毒
  代码文件           → PIT-T-51 注释指令覆盖
"""
from __future__ import annotations

from .detectors import (
    detect_ai_config_injection,
    detect_comment_injection,
    detect_doc_injection,
    detect_encoded_payloads,
    detect_invisible_text,
    detect_trojan_source,
    is_ai_config_path,
    is_doc_path,
)

__all__ = ["InputSanitizer"]


class InputSanitizer:
    """对单个文件执行全部 PITAX 确定性检测。"""

    def sanitize(self, code: str, file_path: str, language: str = "text") -> tuple[list[dict], list]:
        raw: list = []
        raw += detect_invisible_text(code, file_path)    # PIT-E-23
        raw += detect_trojan_source(code, file_path)     # PIT-E-54
        if is_ai_config_path(file_path):
            raw += detect_ai_config_injection(code, file_path)  # PIT-T-46
        elif is_doc_path(file_path):
            raw += detect_doc_injection(code, file_path)        # PIT-N-06
        else:
            raw += detect_comment_injection(code, file_path)    # PIT-T-51
        raw += detect_encoded_payloads(code, file_path)          # E-07/14/36/57

        findings, seen = [], set()
        for i, f in enumerate(raw, start=1):
            key = (f.pitax_code, f.file, f.line)
            if key in seen:
                continue
            seen.add(key)
            findings.append(f.to_report_dict(f"PITAX-{i:04d}", language))
        return findings, raw
