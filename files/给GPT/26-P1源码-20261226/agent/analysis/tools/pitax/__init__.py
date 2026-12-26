"""CodeRisk Cloud — PITAX 检测模块（P1 迁移；Arcanum Prompt Injection Taxonomy v1.6.1）。
Based on the Arcanum Prompt Injection Taxonomy by Jason Haddix,
Arcanum Information Security (arcanum-sec.com). CC BY 4.0.

来源：arcanum-spark codeark/pitax/__init__.py（master a96626a, MIT）。
P1 差异：不导出目录扫描入口（按设计排除）。
"""
from .sanitizer import InputSanitizer
from .sarif import build_sarif
from .rules import ALL_RULES, PRIMARY_RULES, PITAX_RULES, PITAX_VERSION, get_rule

__all__ = [
    "InputSanitizer", "build_sarif",
    "ALL_RULES", "PRIMARY_RULES", "PITAX_RULES", "PITAX_VERSION", "get_rule",
]
